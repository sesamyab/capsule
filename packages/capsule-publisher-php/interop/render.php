<?php

/**
 * Renders pages and mints share grants with the PHP publisher, for the
 * cross-language round trip in php-round-trip.test.ts.
 *
 * stdin:  {"config": {origin, signingKeyPem, signingKid, periodKeySecret?, periodMinutes?,
 *                     issuers: [{issuerName, keyId, publicKeyPem}]},
 *          "renders": [{resourceId, data, items: [{name, value, contentType?, accessGroups?}]}],
 *          "shareGrants": [{resourceId, contentNames, expiresInSeconds?, issuingAuthority?, audience?}]}
 * stdout: {"renders": [{dcaData, sealedContent, markup}], "shareGrants": [token]}
 */

declare(strict_types=1);

require __DIR__ . '/../../../vendor/autoload.php';

use Sesamy\Capsule\Publisher\ContentItem;
use Sesamy\Capsule\Publisher\IssuerConfig;
use Sesamy\Capsule\Publisher\Publisher;
use Sesamy\Capsule\Publisher\PublisherConfig;
use Sesamy\Capsule\Publisher\RenderOptions;
use Sesamy\Capsule\Publisher\ShareGrantOptions;

$input = (string) stream_get_contents(STDIN);
$request = json_decode($input, true, 512, JSON_THROW_ON_ERROR);
// Resource data keeps JSON objects as objects, so {} stays an object.
$objects = json_decode($input, false, 512, JSON_THROW_ON_ERROR);

$config = $request['config'];
$publisher = new Publisher(new PublisherConfig(
    origin: $config['origin'],
    signingKeyPem: $config['signingKeyPem'],
    signingKid: $config['signingKid'],
    issuers: array_map(
        static fn (array $issuer): IssuerConfig => new IssuerConfig($issuer['issuerName'], $issuer['keyId'], $issuer['publicKeyPem']),
        $config['issuers'],
    ),
    periodKeySecret: $config['periodKeySecret'] ?? null,
    periodMinutes: $config['periodMinutes'] ?? 60,
));

$output = ['renders' => [], 'shareGrants' => []];
foreach ($request['renders'] ?? [] as $index => $render) {
    $result = $publisher->render(new RenderOptions(
        resourceId: $render['resourceId'],
        data: $objects->renders[$index]->data,
        items: array_map(
            static fn (array $item): ContentItem => new ContentItem(
                $item['name'],
                $item['value'],
                $item['contentType'] ?? 'text/html',
                $item['accessGroups'] ?? [],
            ),
            $render['items'],
        ),
    ));
    $output['renders'][] = [
        'dcaData' => $result->dcaData,
        'sealedContent' => $result->sealedContent,
        'markup' => $result->markup,
    ];
}
foreach ($request['shareGrants'] ?? [] as $grant) {
    $output['shareGrants'][] = $publisher->createShareGrant(new ShareGrantOptions(
        resourceId: $grant['resourceId'],
        contentNames: $grant['contentNames'],
        expiresInSeconds: $grant['expiresInSeconds'] ?? null,
        issuingAuthority: $grant['issuingAuthority'] ?? null,
        audience: $grant['audience'] ?? null,
    ));
}

echo json_encode($output, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
