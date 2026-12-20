<?php

/** Runs each whole program of README.md and looks at what it prints. */

$text = file_get_contents(__DIR__ . '/../README.md');
preg_match_all('/```php\n(<\?php\n.*?)```/s', $text, $programs);
$expected = ["user-1 is admin\nrefused: audience_mismatch\n", "user-1\n"];
foreach ($programs[1] as $at => $program) {
    ob_start();
    eval('?>' . $program);
    if (ob_get_clean() !== $expected[$at]) {
        exit("program $at of the README prints something else\n");
    }
}
echo count($programs[1]), " programs of the README run\n";
