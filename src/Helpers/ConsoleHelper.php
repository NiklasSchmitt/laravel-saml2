<?php

namespace NiklasSchmitt\Saml2\Helpers;

/**
 * Class ConsoleHelper
 *
 * @package App\Helpers
 */
class ConsoleHelper
{
    /**
     * Convert a string like "field1:value1,field2:value" to the array
     *
     * Also supports one-dimensional array in the representation "value1,value2,value3"
     *
     * @param string|null $string
     * @param non-empty-string $valueDelimiter
     * @param string $itemDelimiter
     *
     * @return array<int|string, string>
     */
    public static function stringToArray(?string $string = null, string $valueDelimiter = ':', string $itemDelimiter = ','): array
    {
        if(is_null($string)) {
            return [];
        }

        $values = [];
        $items = preg_split('/' . preg_quote($itemDelimiter, '/') . '/', $string, -1, PREG_SPLIT_NO_EMPTY) ?: [];

        foreach ($items as $index => $item) {
            $pair = explode($valueDelimiter, $item, 2);

            if (!isset($pair[1])) {
                // a value without a name: it is numbered
                $values[$index] = trim($pair[0]);

                continue;
            }

            $values[trim($pair[0])] = trim($pair[1]);
        }

        return $values;
    }

    /**
     * Converts an array to string
     *
     * ['one', 'two', 'three'] to 'one, two, three',
     * ['one' => 1, 'two' => 2, 'three' => 3] to 'one:1,two:2,three:3'
     *
     * @param array<int|string, mixed> $array
     *
     * @return string
     */
    public static function arrayToString(array $array): string
    {
        $values = [];

        foreach ($array as $key => $value) {
            if(is_array($value)) {
                continue;
            }

            $values[] = is_string($key)
                ? $key . ':' . $value
                : $value;
        }

        return implode(',', $values);
    }
}