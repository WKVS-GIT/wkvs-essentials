<?php

declare(strict_types=1);

namespace Wkvs\Essentials;

use WkvsRedis;

class RateLimiter
{
    /** @var string Lua script for atomic token bucket operations */
    private const LUA_SCRIPT = <<<'LUA'
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local refill_interval = tonumber(ARGV[3])
local now = tonumber(ARGV[4])

-- Get current state or initialize
local bucket = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens = tonumber(bucket[1])
local last_refill = tonumber(bucket[2])

-- Initialize if this is the first request
if tokens == nil then
    tokens = capacity
    last_refill = now
end

-- Calculate token refill
local time_passed = now - last_refill
local refills = math.floor(time_passed / refill_interval)

if refills > 0 then
    tokens = math.min(capacity, tokens + (refills * refill_rate))
    last_refill = last_refill + (refills * refill_interval)
end

-- Try to consume a token
local allowed = 0
if tokens >= 1 then
    tokens = tokens - 1
    allowed = 1
end

-- Update state
redis.call('HSET', key, 'tokens', tokens, 'last_refill', last_refill)

-- Delete the key after one hour
redis.call('EXPIRE', key, 3600)

-- Return result: allowed (1 or 0) and remaining tokens
return {allowed, tokens}
LUA;

    private Redis $redis;
    private int $capacity;
    private float $refillRate;
    private float $refillInterval;
    private string $scriptSha;
    private bool $scriptLoaded = false;

    /**
     * Initialize the token bucket rate limiter.
     *
     * @param int         $capacity       Maximum number of tokens in the bucket (default: 10)
     * @param float       $refillRate     Number of tokens added per refill interval (default: 1.0)
     * @param float       $refillInterval Time in seconds between refills (default: 1.0)
     * @param Redis|null  $redis          Connected Redis instance. If null, creates and connects a WkvsRedis instance.
     * @throws WkvsException When creating/connecting the default Redis client fails.
     */
    public function __construct(
        int $capacity = 10,
        float $refillRate = 1.0,
        float $refillInterval = 1.0,
        ?Redis $redis = null
    ) {
        $this->capacity = $capacity;
        $this->refillRate = $refillRate;
        $this->refillInterval = $refillInterval;

        if ($redis === null) {
            $wkvsRedis = new WkvsRedis();
            $wkvsRedis->connectWithEnv();
            $this->redis = $wkvsRedis;
        } else {
            $this->redis = $redis;
        }

        $this->scriptSha = sha1(self::LUA_SCRIPT);
    }

    /**
     * Ensure the Lua script is loaded into Redis.
     */
    private function ensureScriptLoaded(): void
    {
        if (!$this->scriptLoaded) {
            try {
                $sha = $this->redis->script('LOAD', self::LUA_SCRIPT);
                if (is_string($sha) && $sha !== '') {
                    $this->scriptSha = $sha;
                    $this->scriptLoaded = true;
                }
            } catch (Throwable) {
                // Fall back to EVAL when allow() runs
            }
        }
    }

    /**
     * Check if a request should be allowed for the given key.
     *
     * @param string $key The rate limit key (e.g., 'user:123', 'api:endpoint:xyz')
     * @return array{allowed: bool, remaining: float}
     * @throws WkvsException When script execution fails or returns an unexpected response.
     */
    public function allow(string $key): array
    {
        $this->ensureScriptLoaded();

        $args = [
            $key,
            $this->capacity,
            $this->refillRate,
            $this->refillInterval,
            microtime(true),
        ];

        try {
            $result = $this->redis->evalSha($this->scriptSha, $args, 1);
            if ($result === false) {
                $this->scriptLoaded = false;
                $result = $this->redis->eval(self::LUA_SCRIPT, $args, 1);
            }
        } catch (Throwable) {
            $this->scriptLoaded = false;
            try {
                $result = $this->redis->eval(self::LUA_SCRIPT, $args, 1);
            } catch (Throwable $e) {
                error_log('TokenBucket Lua execution failed: ' . $e->getMessage());
                throw new WkvsException(500, 'Rate limiter error');
            }
        }

        if (!is_array($result) || !array_key_exists(0, $result) || !array_key_exists(1, $result)) {
            error_log('TokenBucket Lua returned unexpected result.');
            throw new WkvsException(500, 'Rate limiter error');
        }

        return [
            'allowed' => (bool) $result[0],
            'remaining' => (float) $result[1],
        ];
    }
}
