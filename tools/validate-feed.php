<?php
declare(strict_types=1);

const FEED_HOST = 'updates.online-creations.com';
const SIGNATURE_DOMAIN = 'oc-wp-plugin-v1';
const MAX_PACKAGE_BYTES = 52428800;
const CHANNELS = ['stable', 'staging'];

function requireCheck(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function readRequiredFile(string $path): string
{
    requireCheck(is_file($path) && is_readable($path), "$path: required readable file is missing.");
    $contents = @file_get_contents($path);
    requireCheck($contents !== false, "$path: unable to read file.");
    return $contents;
}

function readJsonObject(string $path): stdClass
{
    try {
        $document = json_decode(readRequiredFile($path), false, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException $error) {
        throw new RuntimeException("$path: invalid JSON ({$error->getMessage()}).", 0, $error);
    }
    requireCheck($document instanceof stdClass, "$path: expected a JSON object.");
    return $document;
}

function scanCheckout(string $directory = '.'): void
{
    foreach (new FilesystemIterator($directory, FilesystemIterator::SKIP_DOTS) as $entry) {
        $name = $entry->getFilename();
        $path = $entry->getPathname();
        if ($directory === '.' && $name === '.git') {
            continue;
        }

        requireCheck(!$entry->isLink(), "$path: symbolic links are not allowed in the checkout.");
        if ($entry->isDir()) {
            scanCheckout($path);
            continue;
        }

        requireCheck(
            preg_match('/(?:\.(?:key|pem)\z|secret)/i', $name) !== 1,
            "$path: filename matches a prohibited private-key pattern."
        );
    }
}

function isHttpsUrl(mixed $url): bool
{
    if (!is_string($url) || preg_match('/[\x00-\x20\x7F]/', $url) === 1) {
        return false;
    }
    $parts = parse_url($url);
    return is_array($parts) && strtolower($parts['scheme'] ?? '') === 'https' && !empty($parts['host']);
}

function sortJsonObjects(mixed $value): mixed
{
    if ($value instanceof stdClass) {
        $properties = get_object_vars($value);
        ksort($properties, SORT_STRING);
        return (object) array_map('sortJsonObjects', $properties);
    }
    if (is_array($value)) {
        return array_map('sortJsonObjects', $value);
    }
    return $value;
}

function validateZip(string $zipPath, string $slug): void
{
    $zip = new ZipArchive();
    $result = $zip->open($zipPath, ZipArchive::RDONLY | ZipArchive::CHECKCONS);
    requireCheck($result === true, "$zipPath: unable to open a consistent ZIP archive (code $result).");

    try {
        $prefix = "$slug/";
        $bootstrap = "$slug/$slug.php";
        $hasBootstrap = false;

        for ($index = 0; $index < $zip->numFiles; $index++) {
            $name = $zip->getNameIndex($index);
            requireCheck(is_string($name), "$zipPath: cannot read ZIP entry #$index.");
            $entry = "$zipPath: ZIP entry #$index " . json_encode($name, JSON_INVALID_UTF8_SUBSTITUTE);
            requireCheck(str_starts_with($name, $prefix), "$entry: expected prefix $prefix.");
            requireCheck(!str_contains($name, '\\'), "$entry: backslashes are prohibited.");
            requireCheck(!in_array('..', explode('/', $name), true), "$entry: contains a traversal segment.");
            requireCheck(preg_match('/[\x00-\x1F\x7F]/', $name) !== 1, "$entry: contains a control character.");

            $unixType = 0;
            if ($zip->getExternalAttributesIndex($index, $os, $attributes) && $os === ZipArchive::OPSYS_UNIX) {
                $unixType = ($attributes >> 16) & 0170000;
            }
            requireCheck($unixType !== 0120000, "$entry: symbolic links are prohibited.");

            if ($name === $bootstrap && $unixType !== 0040000) {
                $hasBootstrap = true;
            }
        }

        requireCheck($hasBootstrap, "$zipPath: missing plugin bootstrap $bootstrap.");
    } finally {
        $zip->close();
    }
}

function validateMetadata(
    string $path,
    stdClass $metadata,
    string $slug,
    string $expectedChannel,
    string $publicKey
): string {
    requireCheck(($metadata->schema_version ?? null) === 1, "$path: schema_version must be 1.");
    requireCheck(($metadata->slug ?? null) === $slug, "$path: slug must be $slug.");

    $version = $metadata->version ?? null;
    requireCheck(
        is_string($version) && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?\z/', $version) === 1,
        "$path: version must follow the plugin update version format."
    );
    requireCheck(in_array($expectedChannel, CHANNELS, true), "$path: unrecognized channel filename.");
    requireCheck(($metadata->channel ?? null) === $expectedChannel, "$path: channel must be $expectedChannel.");
    requireCheck(($metadata->signature_algorithm ?? null) === 'ed25519', "$path: signature_algorithm must be ed25519.");
    requireCheck(($metadata->signature_domain ?? null) === SIGNATURE_DOMAIN, "$path: invalid signature_domain.");
    foreach (['homepage', 'author_profile'] as $field) {
        requireCheck(isHttpsUrl($metadata->$field ?? null), "$path: $field must be a valid HTTPS URL.");
    }

    $zipPath = "plugins/$slug/releases/$slug-$version.zip";
    $expectedUrl = 'https://' . FEED_HOST . '/' . $zipPath;
    requireCheck(
        !str_contains($zipPath, '..') && ($metadata->download_url ?? null) === $expectedUrl,
        "$path: download_url must be the canonical HTTPS release ZIP URL ($expectedUrl), with no traversal."
    );
    requireCheck(is_file($zipPath) && is_readable($zipPath), "$path: referenced ZIP is missing or unreadable ($zipPath).");

    $size = $metadata->size_bytes ?? null;
    requireCheck(
        is_int($size) && $size > 0 && $size <= MAX_PACKAGE_BYTES,
        "$path: size_bytes must be an integer between 1 and " . MAX_PACKAGE_BYTES . '.'
    );
    $actualSize = @filesize($zipPath);
    requireCheck($actualSize === $size, "$path: size_bytes does not match $zipPath (expected $size, found " . var_export($actualSize, true) . ').');

    $sha256 = $metadata->sha256 ?? null;
    requireCheck(
        is_string($sha256) && preg_match('/^[a-f0-9]{64}\z/i', $sha256) === 1,
        "$path: sha256 must contain 64 hexadecimal characters."
    );
    $sha256 = strtolower($sha256);
    requireCheck(@hash_file('sha256', $zipPath) === $sha256, "$path: SHA-256 digest does not match $zipPath.");

    $encodedSignature = $metadata->signature ?? null;
    $signature = is_string($encodedSignature) ? base64_decode(trim($encodedSignature), true) : false;
    requireCheck(
        is_string($signature) && strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES,
        "$path: signature must decode to a 64-byte Ed25519 signature."
    );
    $message = SIGNATURE_DOMAIN . "\n$slug\n$version\n$sha256\n$size";
    requireCheck(
        sodium_crypto_sign_verify_detached($signature, $message, $publicKey),
        "$path: Ed25519 signature verification failed."
    );

    validateZip($zipPath, $slug);
    return $zipPath;
}

function validatePlugin(string $slug, stdClass $entry): array
{
    requireCheck(preg_match('/^[a-z0-9]+(?:-[a-z0-9]+)*\z/', $slug) === 1, "Invalid plugin directory name: $slug.");
    $directory = "plugins/$slug";
    $url = 'https://' . FEED_HOST . '/' . $directory;
    requireCheck(($entry->slug ?? null) === $slug, "catalog.json: $slug has a mismatched slug.");
    foreach (['name', 'description'] as $field) {
        requireCheck(
            is_string($entry->$field ?? null) && trim($entry->$field) !== '',
            "catalog.json: $slug must have a nonempty $field."
        );
    }
    requireCheck(($entry->update_uri ?? null) === "$url/", "catalog.json: $slug has an invalid update_uri.");
    requireCheck(($entry->metadata_url ?? null) === "$url/metadata.json", "catalog.json: $slug has an invalid metadata_url.");
    $channels = $entry->channels ?? null;
    requireCheck(
        $channels instanceof stdClass && property_exists($channels, 'stable') && property_exists($channels, 'staging'),
        "catalog.json: $slug must declare stable and staging channels."
    );

    $keyPath = "$directory/public-key.txt";
    $encodedKey = trim(readRequiredFile($keyPath));
    $publicKey = base64_decode($encodedKey, true);
    requireCheck(
        is_string($publicKey) && strlen($publicKey) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            && base64_encode($publicKey) === $encodedKey,
        "$keyPath: expected a base64-encoded 32-byte Ed25519 public key on one line."
    );
    requireCheck(($entry->public_key_b64 ?? null) === $encodedKey, "catalog.json: $slug public_key_b64 does not match $keyPath.");

    $feeds = [];
    $rootFeed = "$directory/metadata.json";
    if (file_exists($rootFeed)) {
        $feeds[$rootFeed] = 'stable';
    }

    $channelDirectory = "$directory/channels";
    if (file_exists($channelDirectory)) {
        requireCheck(is_dir($channelDirectory), "$channelDirectory: expected a directory.");
        foreach (new FilesystemIterator($channelDirectory, FilesystemIterator::SKIP_DOTS) as $channelFile) {
            if ($channelFile->getExtension() === 'json') {
                $feeds[$channelDirectory . '/' . $channelFile->getFilename()] = $channelFile->getBasename('.json');
            }
        }
    }

    $packages = [];
    $metadataByPath = [];
    foreach ($feeds as $path => $channel) {
        $metadata = readJsonObject($path);
        $packages[] = validateMetadata($path, $metadata, $slug, $channel, $publicKey);
        $metadataByPath[$path] = $metadata;
    }

    $stableFeed = "$channelDirectory/stable.json";
    if (isset($metadataByPath[$rootFeed], $metadataByPath[$stableFeed])) {
        requireCheck(
            json_encode(sortJsonObjects($metadataByPath[$rootFeed]), JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR)
                === json_encode(sortJsonObjects($metadataByPath[$stableFeed]), JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR),
            "$rootFeed and $stableFeed must contain semantically identical JSON."
        );
    }

    foreach (CHANNELS as $channelName) {
        $channelFilePath = "$channelDirectory/$channelName.json";
        if (isset($metadataByPath[$channelFilePath])) {
            $catalogChannel = $channels->$channelName ?? null;
            $catalogVersion = is_string($catalogChannel)
                ? $catalogChannel
                : ($catalogChannel instanceof stdClass ? ($catalogChannel->version ?? null) : null);
            requireCheck(
                $catalogVersion === $metadataByPath[$channelFilePath]->version,
                "catalog.json: $slug channels.$channelName version does not match $channelFilePath."
            );
        }
    }

    return $packages;
}

function validateFeed(bool $allowEmpty): void
{
    scanCheckout();
    requireCheck(
        in_array(readRequiredFile('CNAME'), [FEED_HOST . "\n", FEED_HOST . "\r\n"], true),
        'CNAME: expected a single line with ' . FEED_HOST . ' followed by a newline.'
    );
    requireCheck(readRequiredFile('.nojekyll') === '', '.nojekyll: expected an empty file.');

    $catalog = readJsonObject('catalog.json');
    requireCheck(($catalog->schema_version ?? null) === 1, 'catalog.json: schema_version must be 1.');
    requireCheck(($catalog->host ?? null) === FEED_HOST, 'catalog.json: host must be ' . FEED_HOST . '.');
    requireCheck(($catalog->plugins ?? null) instanceof stdClass, 'catalog.json: plugins must be a JSON object.');
    requireCheck(is_dir('plugins'), 'plugins/: required plugin directory is missing.');

    $validatedPlugins = [];
    $packages = [];
    foreach (new FilesystemIterator('plugins', FilesystemIterator::SKIP_DOTS) as $entry) {
        if (!$entry->isDir()) {
            continue;
        }
        $slug = $entry->getFilename();
        $catalogEntry = $catalog->plugins->$slug ?? null;
        requireCheck($catalogEntry instanceof stdClass, "catalog.json: missing plugin entry for $slug.");
        foreach (validatePlugin($slug, $catalogEntry) as $zipPath) {
            $packages[$zipPath] = true;
        }
        $validatedPlugins[$slug] = true;
    }
    foreach ($catalog->plugins as $slug => $catalogEntry) {
        requireCheck(isset($validatedPlugins[$slug]), "catalog.json: $slug has no matching plugin directory.");
    }

    $releaseCount = count($packages);
    requireCheck($allowEmpty || $releaseCount > 0, 'No releases found. Use --allow-empty to validate an unpublished scaffold.');
    printf("Feed validation passed. Plugins: %d. Verified release ZIPs: %d.%s\n",
        count($validatedPlugins), $releaseCount, $releaseCount === 0 ? ' Empty feed allowed.' : '');
}

try {
    $arguments = array_slice($argv, 1);
    requireCheck($arguments === [] || $arguments === ['--allow-empty'], 'Usage: php tools/validate-feed.php [--allow-empty]');
    requireCheck(PHP_VERSION_ID >= 80200 && extension_loaded('sodium') && extension_loaded('zip'), 'PHP 8.2+ with sodium and zip is required.');
    requireCheck(chdir(dirname(__DIR__)), 'Unable to enter the feed repository.');
    validateFeed($arguments === ['--allow-empty']);
} catch (Throwable $error) {
    fwrite(STDERR, 'Feed validation failed: ' . $error->getMessage() . PHP_EOL);
    exit(1);
}
