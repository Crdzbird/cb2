<?php

declare(strict_types=1);

namespace Cb2\OAuth\Tests;

/** The web server of PHP on this computer, for key lists. */
final class Server
{
    public readonly string $address;
    private string $folder;

    /** @var resource */
    private $process;

    /** @param array<mixed> $body */
    public function __construct(array $body)
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $name = stream_socket_get_name($socket, false);
        fclose($socket);
        $this->folder = sys_get_temp_dir() . '/cb2-oauth-' . bin2hex(random_bytes(6));
        mkdir($this->folder);
        $this->say($body);
        file_put_contents("$this->folder/index.php", <<<'PHP'
            <?php
            file_put_contents(__DIR__ . '/hits', 'x', FILE_APPEND);
            http_response_code((int) file_get_contents(__DIR__ . '/status'));
            header('Location: /elsewhere', false, (int) file_get_contents(__DIR__ . '/status'));
            echo file_get_contents(__DIR__ . '/body');
            PHP);
        $quiet = ['file', '/dev/null', 'w'];
        $this->process = proc_open([PHP_BINARY, '-S', $name, "$this->folder/index.php"], [1 => $quiet, 2 => $quiet], $pipes);
        for ($i = 0; $i < 100 && @fsockopen('127.0.0.1', (int) explode(':', $name)[1]) === false; $i++) {
            usleep(20_000);
        }
        $this->address = "http://$name/keys";
    }

    /** @param array<mixed> $body */
    public function say(array $body, int $status = 200): void
    {
        file_put_contents("$this->folder/body", json_encode($body));
        file_put_contents("$this->folder/status", (string) $status);
    }

    public function hits(): int
    {
        clearstatcache();
        return is_file("$this->folder/hits") ? filesize("$this->folder/hits") : 0;
    }

    public function __destruct()
    {
        proc_terminate($this->process);
        proc_close($this->process);
        array_map(unlink(...), glob("$this->folder/*"));
        rmdir($this->folder);
    }
}
