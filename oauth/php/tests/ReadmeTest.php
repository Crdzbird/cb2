<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

use PHPUnit\Framework\TestCase;

/** Gives the programs of README.md to phpstan. */
final class ReadmeTest extends TestCase
{
    public function testTheTypesOfEveryProgramAreRight(): void
    {
        preg_match_all('/```php\n(.*?)```/s', file_get_contents(__DIR__ . '/../README.md'), $programs);
        $uses = $body = '';
        foreach (explode("\n", implode('', $programs[1])) as $line) {
            str_starts_with($line, 'use ') ? $uses .= "$line\n" : $body .= "    $line\n";
        }
        $file = tempnam(sys_get_temp_dir(), 'readme') . '.php';
        file_put_contents($file, "<?php\n\n$uses\nfunction userIdOf(mixed \$email): string\n{\n    return print_r(\$email, true);\n}\n\nfunction readme(\\Psr\\SimpleCache\\CacheInterface \$cache, "
            . "string \$authorization, string \$jwt, string \$idToken, string \$nonceOfThisLogin, string \$privateKey, string \$cb2Token): void\n{\n$body}\n");
        $root = dirname(__DIR__);
        $command = [PHP_BINARY, "$root/vendor/bin/phpstan", 'analyse', '--no-progress', '--error-format=raw', '--memory-limit=1G', '-c', "$root/phpstan.neon", $file];
        exec(implode(' ', array_map(escapeshellarg(...), $command)) . ' 2>&1', $output, $status);
        unlink($file);
        self::assertSame(0, $status, implode("\n", $output));
    }
}
