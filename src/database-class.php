<?php

declare(strict_types=1);

namespace Wkvs\Essentials;
use \mysqli;
use Throwable;
use Wkvs\Essentials\DatabaseException;
use Wkvs\Essentials\User;

/**
 * Database helper class for WKVS MySQLi operations.
 */
class Database
{
    private mysqli $db_conn;

    /**
     * Connects using the public/guest database credentials (SELECT, INSERT, UPDATE).
     *
     * @param bool $return When true, returns false on failure instead of throwing DatabaseException.
     * @return bool True when the connection succeeds, or false when $return is true and connection fails.
     * @throws DatabaseException When connection fails and $return is false.
     */
    public function connectPublic(bool $return = false): bool
    {
        try {
            $this->connect(false);
            return true;
        } catch (Throwable $e) {
            error_log('Public database connection failed: ' . $e->getMessage());
            if ($return) {
                return false;
            }
            throw new DatabaseException('Verbindung zur Datenbank fehlgeschlagen.', (int) $e->getCode(), $e);
        }
    }

    /**
     * Connects using authenticated WKVS user credentials (includes DELETE permissions).
     *
     * @param string $login_type Role identifier ("kampfrichter", "trainer", "wk_leitung", "websocket").
     * @param bool $return When true, returns false on failure instead of throwing DatabaseException.
     * @return bool True when the connection succeeds, or false when $return is true and connection fails.
     * @throws DatabaseException When connection fails and $return is false.
     */
    public function connectLogedIn(string $login_type, bool $return = false): bool
    {
        $allowedRoles = ['kampfrichter', 'trainer', 'wk_leitung', 'websocket'];
        if (!in_array($login_type, $allowedRoles, true)) {
            error_log('Invalid login type provided: ' . $login_type);
            if ($return) {
                return false;
            }
            http_response_code(403);
            throw new DatabaseException('Ungültige Benutzerrolle.');
        }

        User::iniWkvsSession();

        User::checkUserPermission($login_type);

        try {
            $this->connect(true);
            return true;
        } catch (Throwable $e) {
            error_log('Authenticated database connection failed: ' . $e->getMessage());
            if ($return) {
                return false;
            }
            throw new DatabaseException('Verbindung zur Datenbank fehlgeschlagen.', (int) $e->getCode(), $e);
        }
    }

    /**
     * Initializes the MySQLi connection using environment configuration.
     *
     * @param bool $isLoggedIn True to load authenticated user credentials, false for guest credentials.
     * @return void
     * @throws DatabaseException When configuration is invalid or the connection cannot be established.
     */
    private function connect(bool $isLoggedIn = false): void
    {
        Tools::loadEnvFile($isLoggedIn ? '.env.db-wkvs-user' : '.env.db-guest');

        $host = (string) ($_ENV['DB_HOST'] ?? '');
        $user = (string) ($isLoggedIn ? ($_ENV['DB_USER'] ?? '') : ($_ENV['DB_GUEST_USER'] ?? ''));
        $password = (string) ($isLoggedIn ? ($_ENV['DB_PASSWORD'] ?? '') : ($_ENV['DB_GUEST_PASSWORD'] ?? ''));
        $database_name = (string) ($_ENV['DB_NAME'] ?? '');
        $port = (int) ($_ENV['DB_PORT'] ?? 0);

        if ($host === '' || $user === '' || $password === '' || $database_name === '' || $port <= 0) {
            error_log('Database configuration is missing required values.');
            throw new DatabaseException('Datenbankkonfiguration ist unvollständig.');
        }

        try {
            $mysqli = new mysqli($host, $user, $password, $database_name, $port);
        } catch (Throwable $e) {
            error_log('MySQLi instantiation failed: ' . $e->getMessage());
            throw new DatabaseException('Verbindung zur Datenbank fehlgeschlagen.', (int) $e->getCode(), $e);
        }

        if ($mysqli->connect_errno) {
            error_log('MySQLi connect_errno (' . $mysqli->connect_errno . '): ' . $mysqli->connect_error);
            throw new DatabaseException('Verbindung zur Datenbank fehlgeschlagen.', (int) $mysqli->connect_errno);
        }

        if (!$mysqli->set_charset('utf8mb4')) {
            error_log('MySQLi set_charset failed: ' . $mysqli->error);
            throw new DatabaseException('Datenbankzeichensatz konnte nicht gesetzt werden.', (int) $mysqli->errno);
        }

        $this->db_conn = $mysqli;
    }

    /**
     * Updates rows in a table using a prepared statement.
     *
     * @param string $table Target table name.
     * @param array<string, mixed> $data Associative array of column => new value pairs.
     * @param array<string, mixed> $where Associative array of column => condition value pairs (AND-joined).
     * @return int Number of affected rows.
     * @throws DatabaseException When input is invalid or statement preparation/execution fails.
     */
    public function update(string $table, array $data, array $where): int
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (empty($data) || empty($where)) {
            throw new DatabaseException('Ungültige Parameter für die Aktualisierung.');
        }

        $set = [];
        $params = [];
        foreach ($data as $col => $val) {
            $cleanCol = $this->sanitizeIdentifier((string) $col);
            $set[] = "`{$cleanCol}` = ?";
            $params[] = $val;
        }

        $cond = [];
        foreach ($where as $col => $val) {
            $cleanCol = $this->sanitizeIdentifier((string) $col);
            $cond[] = "`{$cleanCol}` = ?";
            $params[] = $val;
        }

        $sql = "UPDATE `{$cleanTable}` SET " . implode(', ', $set) . ' WHERE ' . implode(' AND ', $cond);

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            $types = $this->buildParamTypes($params);
            if (!$stmt->bind_param($types, ...$params)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $affectedRows = $stmt->affected_rows;
            $stmt->close();

            return $affectedRows;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database update failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Deletes rows from a table using a prepared statement.
     *
     * @param string $table Target table name.
     * @param array<string, mixed> $where Associative array of column => value conditions (AND-joined).
     * @return void
     * @throws DatabaseException When conditions are empty or statement preparation/execution fails.
     */
    public function delete(string $table, array $where): void
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (empty($where)) {
            throw new DatabaseException('Löschbedingung darf nicht leer sein.');
        }

        $params = [];
        $cond = [];
        foreach ($where as $col => $val) {
            $cleanCol = $this->sanitizeIdentifier((string) $col);
            $cond[] = "`{$cleanCol}` = ?";
            $params[] = $val;
        }

        $sql = "DELETE FROM `{$cleanTable}` WHERE " . implode(' AND ', $cond);

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            $types = $this->buildParamTypes($params);
            if (!$stmt->bind_param($types, ...$params)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $stmt->close();
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database delete failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Selects rows from a table using a prepared statement.
     *
     * @param string $table Table name.
     * @param array<int, string>|string $columns Array of column names or "*" for all columns.
     * @param string|null $where Optional WHERE clause (without the "WHERE" keyword).
     * @param array<int, mixed> $params Bound parameter values for placeholders in $where.
     * @param string|null $order Optional ORDER BY clause (without the "ORDER BY" keyword).
     * @param string|null $limit Optional LIMIT clause (without the "LIMIT" keyword).
     * @return array<int, array<string, mixed>> Array of associative result rows.
     * @throws DatabaseException When statement preparation, binding, or execution fails.
     */
    public function select(
        string $table,
        array|string $columns = '*',
        ?string $where = null,
        array $params = [],
        ?string $order = null,
        ?string $limit = null
    ): array {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (is_array($columns)) {
            if (empty($columns)) {
                throw new DatabaseException('Spaltenliste darf nicht leer sein.');
            }
            $columnSql = implode(', ', array_map(
                fn($col) => '`' . $this->sanitizeIdentifier((string) $col) . '`',
                $columns
            ));
        } else {
            $columnSql = trim($columns) === '*' ? '*' : $columns;
        }

        $sql = "SELECT {$columnSql} FROM `{$cleanTable}`";

        if ($where !== null && trim($where) !== '') {
            $sql .= ' WHERE ' . $where;
        }
        if ($order !== null && trim($order) !== '') {
            $sql .= ' ORDER BY ' . $order;
        }
        if ($limit !== null && trim($limit) !== '') {
            $sql .= ' LIMIT ' . $limit;
        }

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!empty($params)) {
                $types = $this->buildParamTypes($params);
                if (!$stmt->bind_param($types, ...$params)) {
                    $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                    $stmt->close();
                    throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
                }
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $result = $stmt->get_result();
            if ($result === false) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Ergebnis konnte nicht abgerufen werden.', $errno);
            }

            $rows = $result->fetch_all(MYSQLI_ASSOC);
            $stmt->close();

            return is_array($rows) ? $rows : [];
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database select failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Executes a parameterized SQL SELECT query (supporting JOINs, GROUP BY, subqueries, etc.)
     * and returns all result rows as associative arrays.
     *
     * @param string $sql Parameterized SQL SELECT statement.
     * @param array<int, mixed> $params Bound parameter values.
     * @return array<int, array<string, mixed>> Array of associative result rows.
     * @throws DatabaseException When statement preparation, binding, or execution fails.
     */
    public function selectRaw(string $sql, array $params = []): array
    {
        $this->assertConnection();

        if (trim($sql) === '') {
            throw new DatabaseException('SQL-Abfrage darf nicht leer sein.');
        }

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!empty($params)) {
                $types = $this->buildParamTypes($params);
                if (!$stmt->bind_param($types, ...$params)) {
                    $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                    $stmt->close();
                    throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
                }
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $result = $stmt->get_result();
            if ($result === false) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Ergebnis konnte nicht abgerufen werden.', $errno);
            }

            $rows = $result->fetch_all(MYSQLI_ASSOC);
            $stmt->close();

            return is_array($rows) ? $rows : [];
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database selectRaw failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Executes a query expected to return a single scalar value from the first row/column.
     *
     * @param string $sql Parameterized SQL SELECT statement.
     * @param array<int, mixed> $params Bound parameter values.
     * @return mixed The retrieved value, or null if no row is found.
     * @throws DatabaseException When statement preparation, binding, or execution fails.
     */
    public function getSingleValue(string $sql, array $params = []): mixed
    {
        $this->assertConnection();

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!empty($params)) {
                $types = $this->buildParamTypes($params);
                if (!$stmt->bind_param($types, ...$params)) {
                    $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                    $stmt->close();
                    throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
                }
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $value = null;
            if (!$stmt->bind_result($value)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Ergebnis konnte nicht gebunden werden.', $errno);
            }

            $fetched = $stmt->fetch();
            $stmt->close();

            if ($fetched === false) {
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', (int) $this->db_conn->errno);
            }

            return $fetched === null ? null : $value;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database get_single_value failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Retrieves a single configuration variable value by name from the variables table.
     *
     * @param array<int, string>|string $params Variable name as a string or a single-element array.
     * @param string $table Variables table name (defaults to "variables").
     * @return string|null The variable value, or null if not found.
     * @throws DatabaseException When input is invalid or statement preparation/execution fails.
     */
    public function getVariable(array|string $params = [], string $table = 'variables'): ?string
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (is_string($params)) {
            $name = $params;
        } elseif (is_array($params) && count($params) === 1) {
            $name = (string) reset($params);
        } else {
            throw new DatabaseException('Ungültiger Variablenname.');
        }

        if ($name === '') {
            throw new DatabaseException('Variablenname darf nicht leer sein.');
        }

        try {
            $stmt = $this->db_conn->prepare("SELECT `value` FROM `{$cleanTable}` WHERE `name` = ? LIMIT 1");
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!$stmt->bind_param('s', $name)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $value = null;
            if (!$stmt->bind_result($value)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Ergebnis konnte nicht gebunden werden.', $errno);
            }

            $fetched = $stmt->fetch();
            $stmt->close();

            if ($fetched === false) {
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', (int) $this->db_conn->errno);
            }

            if ($fetched === null || $value === null) {
                return null;
            }

            return (string) $value;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database get_variable failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Inserts or updates a single key-value entry in a variables table.
     *
     * @param string $table Variables table name.
     * @param array<string|int, mixed> $params Single-element associative array ["name" => "value"].
     * @return bool True when the operation succeeds.
     * @throws DatabaseException When input is invalid or statement preparation/execution fails.
     */
    public function updateVariable(string $table, array $params = []): bool
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (count($params) !== 1) {
            throw new DatabaseException('Es muss genau ein Variablenwert übergeben werden.');
        }

        $varKey = array_key_first($params);
        if ($varKey === null || (string) $varKey === '') {
            throw new DatabaseException('Ungültiger Variablenname.');
        }

        $value = $params[$varKey];
        if ($value === null || is_array($value) || is_object($value)) {
            throw new DatabaseException('Ungültiger Variablenwert.');
        }

        $keyStr = (string) $varKey;
        $valStr = is_bool($value) ? ($value ? '1' : '0') : (string) $value;

        $sql = "INSERT INTO `{$cleanTable}` (`name`, `value`) VALUES (?, ?) AS new_row
                ON DUPLICATE KEY UPDATE `value` = new_row.`value`";

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!$stmt->bind_param('ss', $keyStr, $valStr)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $stmt->close();
            return true;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database update_variable failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Checks whether at least one matching row exists in a table.
     *
     * @param string $table Target table name.
     * @param string $where WHERE clause condition (without the "WHERE" keyword).
     * @param array<int, mixed> $params Bound parameter values.
     * @return bool True if at least one row matches, false otherwise.
     * @throws DatabaseException When statement preparation, binding, or execution fails.
     */
    public function checkIfValueExists(string $table, string $where, array $params = []): bool
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (trim($where) === '') {
            throw new DatabaseException('Suchbedingung darf nicht leer sein.');
        }

        $sql = "SELECT 1 FROM `{$cleanTable}` WHERE {$where} LIMIT 1";

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!empty($params)) {
                $types = $this->buildParamTypes($params);
                if (!$stmt->bind_param($types, ...$params)) {
                    $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                    $stmt->close();
                    throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
                }
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            if (!$stmt->store_result()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Ergebnis konnte nicht gespeichert werden.', $errno);
            }

            $exists = $stmt->num_rows > 0;
            $stmt->close();

            return $exists;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database check_if_value_exists failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Executes a parameterized SQL statement safely and returns affected rows.
     *
     * @param string $sql Parameterized SQL statement.
     * @param array<int, mixed> $params Bound parameter values.
     * @return int Number of affected rows.
     * @throws DatabaseException When statement preparation, binding, or execution fails.
     */
    public function executeSafeSql(string $sql, array $params = []): int
    {
        $this->assertConnection();

        if (trim($sql) === '') {
            throw new DatabaseException('SQL-Abfrage darf nicht leer sein.');
        }

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!empty($params)) {
                $types = $this->buildParamTypes($params);
                if (!$stmt->bind_param($types, ...$params)) {
                    $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                    $stmt->close();
                    throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
                }
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $affectedRows = $stmt->affected_rows;
            $stmt->close();

            return $affectedRows;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database execute_safe_sql failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Starts a database transaction.
     *
     * @return void
     * @throws DatabaseException When starting the transaction fails.
     */
    public function beginTransaction(): void
    {
        $this->assertConnection();

        try {
            if (!$this->db_conn->begin_transaction()) {
                throw new DatabaseException('Transaktion konnte nicht gestartet werden.', (int) $this->db_conn->errno);
            }
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database begin_transaction failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Transaktion konnte nicht gestartet werden.', $errno, $e);
        }
    }

    /**
     * Rolls back the active database transaction.
     *
     * @return void
     * @throws DatabaseException When rolling back fails.
     */
    public function rollback(): void
    {
        $this->assertConnection();

        try {
            if (!$this->db_conn->rollback()) {
                throw new DatabaseException('Transaktion konnte nicht zurückgesetzt werden.', (int) $this->db_conn->errno);
            }
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database rollback failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Transaktion konnte nicht zurückgesetzt werden.', $errno, $e);
        }
    }

    /**
     * Commits the active database transaction.
     *
     * @return void
     * @throws DatabaseException When committing fails.
     */
    public function commit(): void
    {
        $this->assertConnection();

        try {
            if (!$this->db_conn->commit()) {
                throw new DatabaseException('Transaktion konnte nicht abgeschlossen werden.', (int) $this->db_conn->errno);
            }
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database commit failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Transaktion konnte nicht abgeschlossen werden.', $errno, $e);
        }
    }

    /**
     * Ensures a MySQLi connection has been established before running queries.
     *
     * @return void
     * @throws DatabaseException When no active connection exists.
     */
    private function assertConnection(): void
    {
        if (!isset($this->db_conn) || !($this->db_conn instanceof mysqli)) {
            throw new DatabaseException('Keine aktive Datenbankverbindung vorhanden.');
        }
    }

    /**
     * Sanitizes a SQL table or column identifier to allow only alphanumeric characters and underscores.
     *
     * @param string $identifier Table or column name.
     * @return string Sanitized identifier.
     * @throws DatabaseException When the identifier is empty after sanitization.
     */
    private function sanitizeIdentifier(string $identifier): string
    {
        $clean = preg_replace('/[^a-zA-Z0-9_]/', '', $identifier);
        if (!is_string($clean) || $clean === '') {
            throw new DatabaseException('Ungültiger Datenbankbezeichner.');
        }
        return $clean;
    }

    /**
     * Builds the MySQLi parameter type string from bound parameter values.
     *
     * @param array<int|string, mixed> $params Parameter values.
     * @return string MySQLi type string ("i", "d", "s").
     */
    private function buildParamTypes(array $params): string
    {
        $types = '';
        foreach ($params as $param) {
            if (is_int($param)) {
                $types .= 'i';
            } elseif (is_float($param)) {
                $types .= 'd';
            } else {
                $types .= 's';
            }
        }
        return $types;
    }

    /**
     * Inserts a single row into a table using a prepared statement.
     *
     * @param string $table Target table name.
     * @param array<string, mixed> $data Associative array of column => value pairs.
     * @return int|string Newly inserted auto-increment ID (or 0 if none).
     * @throws DatabaseException When input is invalid or statement preparation/execution fails.
     */
    public function insert(string $table, array $data): int|string
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (empty($data)) {
            throw new DatabaseException('Einfügedaten dürfen nicht leer sein.');
        }

        $columns = [];
        $placeholders = [];
        $params = [];

        foreach ($data as $col => $val) {
            $cleanCol = $this->sanitizeIdentifier((string) $col);
            $columns[] = "`{$cleanCol}`";
            $placeholders[] = '?';
            $params[] = $val;
        }

        $sql = "INSERT INTO `{$cleanTable}` (" . implode(', ', $columns) . ') VALUES (' . implode(', ', $placeholders) . ')';

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            $types = $this->buildParamTypes($params);
            if (!$stmt->bind_param($types, ...$params)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $insertId = $this->db_conn->insert_id;
            $stmt->close();

            return $insertId;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database insert failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Inserts multiple rows into a table in a single prepared statement.
     *
     * @param string $table Target table name.
     * @param array<int, array<string, mixed>> $rows List of associative [column => value] arrays with matching columns.
     * @return int Number of affected rows.
     * @throws DatabaseException When rows are empty, columns mismatch, or statement execution fails.
     */
    public function insert_many(string $table, array $rows): int
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (empty($rows)) {
            throw new DatabaseException('Einfügedaten dürfen nicht leer sein.');
        }

        $firstRow = reset($rows);
        if (!is_array($firstRow) || empty($firstRow)) {
            throw new DatabaseException('Ungültige Einfügedaten.');
        }

        $columns = array_keys($firstRow);
        $cleanColumns = array_map(fn($col) => $this->sanitizeIdentifier((string) $col), $columns);
        $colListSql = implode(', ', array_map(fn($col) => "`{$col}`", $cleanColumns));
        $rowPlaceholderSql = '(' . implode(', ', array_fill(0, count($cleanColumns), '?')) . ')';

        $params = [];
        $rowPlaceholders = [];

        foreach ($rows as $row) {
            if (!is_array($row) || array_keys($row) !== $columns) {
                throw new DatabaseException('Spalten der Datensätze stimmen nicht überein.');
            }
            $rowPlaceholders[] = $rowPlaceholderSql;
            foreach ($columns as $col) {
                $params[] = $row[$col];
            }
        }

        $sql = "INSERT INTO `{$cleanTable}` ({$colListSql}) VALUES " . implode(', ', $rowPlaceholders);

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            $types = $this->buildParamTypes($params);
            if (!$stmt->bind_param($types, ...$params)) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            $affectedRows = $stmt->affected_rows;
            $stmt->close();

            return $affectedRows;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database insert_many failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Counts matching rows in a table using structured [column => value] conditions.
     *
     * @param string $table Target table name.
     * @param array<string, mixed> $where Optional associative [column => value] conditions (AND-joined).
     * @return int Total number of matching rows.
     * @throws DatabaseException When statement preparation, binding, or execution fails.
     */
    public function count(string $table, array $where = []): int
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        $sql = "SELECT COUNT(*) AS `cnt` FROM `{$cleanTable}`";
        $params = [];

        if (!empty($where)) {
            $conditions = [];
            foreach ($where as $col => $val) {
                $cleanCol = $this->sanitizeIdentifier((string) $col);
                if ($val === null) {
                    $conditions[] = "`{$cleanCol}` IS NULL";
                } else {
                    $conditions[] = "`{$cleanCol}` = ?";
                    $params[] = $val;
                }
            }
            $sql .= ' WHERE ' . implode(' AND ', $conditions);
        }

        $count = $this->getSingleValue($sql, $params);
        return (int) ($count ?? 0);
    }

    /**
     * Checks whether at least one row matches structured [column => value] conditions.
     *
     * @param string $table Target table name.
     * @param array<string, mixed> $where Associative [column => value] conditions (AND-joined).
     * @return bool True if at least one matching row exists, false otherwise.
     * @throws DatabaseException When conditions are empty or statement execution fails.
     */
    public function exists(string $table, array $where): bool
    {
        $this->assertConnection();
        $cleanTable = $this->sanitizeIdentifier($table);

        if (empty($where)) {
            throw new DatabaseException('Suchbedingung darf nicht leer sein.');
        }

        $conditions = [];
        $params = [];

        foreach ($where as $col => $val) {
            $cleanCol = $this->sanitizeIdentifier((string) $col);
            if ($val === null) {
                $conditions[] = "`{$cleanCol}` IS NULL";
            } else {
                $conditions[] = "`{$cleanCol}` = ?";
                $params[] = $val;
            }
        }

        $sql = "SELECT 1 FROM `{$cleanTable}` WHERE " . implode(' AND ', $conditions) . ' LIMIT 1';

        try {
            $stmt = $this->db_conn->prepare($sql);
            if ($stmt === false) {
                throw new DatabaseException('Datenbankabfrage konnte nicht vorbereitet werden.', (int) $this->db_conn->errno);
            }

            if (!empty($params)) {
                $types = $this->buildParamTypes($params);
                if (!$stmt->bind_param($types, ...$params)) {
                    $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                    $stmt->close();
                    throw new DatabaseException('Parameter konnten nicht gebunden werden.', $errno);
                }
            }

            if (!$stmt->execute()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno);
            }

            if (!$stmt->store_result()) {
                $errno = (int) ($stmt->errno ?: $this->db_conn->errno);
                $stmt->close();
                throw new DatabaseException('Ergebnis konnte nicht gespeichert werden.', $errno);
            }

            $found = $stmt->num_rows > 0;
            $stmt->close();

            return $found;
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database exists failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankabfrage fehlgeschlagen.', $errno, $e);
        }
    }

    /**
     * Executes a callback inside a database transaction, rolling back on any failure.
     *
     * @template T
     * @param callable(self): T $callback Function receiving this database instance.
     * @return T Return value from the callback.
     * @throws DatabaseException When transaction control or the callback fails.
     */
    public function transactional(callable $callback): mixed
    {
        $this->assertConnection();
        $this->beginTransaction();

        try {
            $result = $callback($this);
            $this->commit();
            return $result;
        } catch (Throwable $e) {
            error_log('Transaction failed and rolled back: ' . $e->getMessage());
            try {
                $this->rollback();
            } catch (Throwable $rollbackError) {
                error_log('Transaction rollback failed: ' . $rollbackError->getMessage());
            }
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Transaktion konnte nicht abgeschlossen werden.', $errno, $e);
        }
    }

    /**
     * Closes the active MySQLi connection if one is open.
     *
     * @return void
     * @throws DatabaseException When closing the connection fails.
     */
    public function close(): void
    {
        if (!isset($this->db_conn) || !($this->db_conn instanceof mysqli)) {
            return;
        }

        try {
            if (!$this->db_conn->close()) {
                throw new DatabaseException('Datenbankverbindung konnte nicht geschlossen werden.', (int) $this->db_conn->errno);
            }
        } catch (DatabaseException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Database close failed: ' . $e->getMessage());
            $errno = (int) ($e->getCode() ?: $this->db_conn->errno);
            throw new DatabaseException('Datenbankverbindung konnte nicht geschlossen werden.', $errno, $e);
        }
    }
}
