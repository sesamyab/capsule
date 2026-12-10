<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

/**
 * The publisher context origin a render signs (docs/spec--core-protocol.md
 * §4.1 `origin`, docs/spec--http-binding.md §3.2): the canonical serialization
 * of an https origin, `https://host[:port]`, with no path, query, fragment or
 * userinfo.
 *
 * PHP has no WHATWG URL parser, so this admits the canonical spellings of a
 * lowercase ASCII hostname or an IPv4 address and refuses everything else,
 * including IPv6 literals. The development profile (http on a loopback host)
 * is not offered.
 *
 * @internal
 */
final class Origin
{
    private const LABEL = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';

    public static function isSignable(mixed $value): bool
    {
        if (!is_string($value)) {
            return false;
        }
        if (preg_match('/^https:\/\/([^\/:?#@]+)(?::([0-9]+))?\z/', $value, $m) !== 1) {
            return false;
        }
        [, $host] = $m;
        $port = $m[2] ?? '';
        if ($port !== '') {
            // The canonical form omits the default port and writes no leading zero.
            if ($port === '443' || $port[0] === '0' || strlen($port) > 5 || (int) $port > 65535) {
                return false;
            }
        }
        if (strlen($host) > 253) {
            return false;
        }
        if (preg_match('/^[0-9.]+\z/', $host) === 1) {
            return self::isCanonicalIpv4($host);
        }
        if (preg_match('/^(?:' . self::LABEL . ')(?:\.' . self::LABEL . ')*\z/', $host) !== 1) {
            return false;
        }
        // A WHATWG host whose last label is numeric parses as IPv4, not as a name.
        $labels = explode('.', $host);
        return preg_match('/^(?:[0-9]+|0x[0-9a-f]*)\z/', end($labels)) !== 1;
    }

    private static function isCanonicalIpv4(string $host): bool
    {
        $parts = explode('.', $host);
        if (count($parts) !== 4) {
            return false;
        }
        foreach ($parts as $part) {
            if ($part === '' || (strlen($part) > 1 && $part[0] === '0') || strlen($part) > 3 || (int) $part > 255) {
                return false;
            }
        }
        return true;
    }
}
