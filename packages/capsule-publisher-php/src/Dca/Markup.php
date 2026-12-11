<?php

declare(strict_types=1);

namespace Sesamy\Capsule\Publisher\Dca;

/**
 * Markup delivery (docs/spec--data-format.md §3 and §5): the `dca-data` and
 * `dca-sealed-content` inert JSON script carriers, written as the reference's
 * adapter-publisher/writeMarkupDelivery.js writes them.
 *
 * @internal
 */
final class Markup
{
    /**
     * @param array<string, mixed>  $dcaData
     * @param array<string, string> $sealedContent ciphertext by contentName, in item order
     */
    public static function write(array $dcaData, array $sealedContent): string
    {
        $carrier = [];
        foreach ($sealedContent as $contentName => $content) {
            $carrier[] = ['contentName' => (string) $contentName, 'content' => $content];
        }
        return implode("\n", [
            '<script type="application/json" class="dca-data">' . self::inert(Json::encode($dcaData)) . '</script>',
            '<script type="application/json" class="dca-sealed-content">',
            self::inert(Json::encode($carrier)),
            '</script>',
        ]);
    }

    /**
     * §3: embedded data must not end or alter the script element. `</script`
     * (any case) and `<!--` get their `<` rewritten to the JSON escape
     * `<`, so JSON.parse still returns the original string.
     */
    private static function inert(string $json): string
    {
        $json = (string) preg_replace_callback('/<\/script/i', static fn (array $m): string => '\\u003c' . substr($m[0], 1), $json);
        return str_replace('<!--', '\\u003c!--', $json);
    }
}
