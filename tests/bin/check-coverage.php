<?php

/**
 * Fails (exit 1) when the line coverage of a PHPUnit clover report is below a minimum.
 *
 * Usage: php tests/bin/check-coverage.php coverage.xml 95
 */

[$script, $file, $minimum] = array_pad($argv, 3, null);

if ($file === null || $minimum === null || !is_file($file)) {
    fwrite(STDERR, "Usage: php {$script} <clover.xml> <minimum percent>\n");
    exit(2);
}

$metrics = simplexml_load_file($file)->project->metrics;
$statements = (int) $metrics['statements'];
$covered = (int) $metrics['coveredstatements'];
$percent = $statements > 0 ? 100 * $covered / $statements : 0.0;

printf("Line coverage: %.2f%% (%d/%d), minimum %s%%\n", $percent, $covered, $statements, $minimum);

exit($percent + 1e-9 >= (float) $minimum ? 0 : 1);
