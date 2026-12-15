<?php

namespace NiklasSchmitt\Saml2\Tests\Unit;

use NiklasSchmitt\Saml2\Helpers\ConsoleHelper;
use PHPUnit\Framework\TestCase;

class ConsoleHelperTest extends TestCase
{
    public function test_an_empty_or_missing_string_is_an_empty_array(): void
    {
        $this->assertSame([], ConsoleHelper::stringToArray(''));
        $this->assertSame([], ConsoleHelper::stringToArray(null));
    }

    public function test_key_value_pairs(): void
    {
        $this->assertSame(
            ['item1' => 'value1', 'item2' => 'value2'],
            ConsoleHelper::stringToArray('item1:value1,item2:value2')
        );
    }

    public function test_whitespace_is_trimmed_and_spaces_inside_a_value_stay(): void
    {
        $this->assertSame(
            ['item1' => 'value1', 'item2' => 'value 2'],
            ConsoleHelper::stringToArray(' item1 :value1 , item2 :value 2')
        );
    }

    public function test_a_value_may_contain_the_delimiter(): void
    {
        $this->assertSame(
            ['homepage' => 'https://example.org:8443/path'],
            ConsoleHelper::stringToArray('homepage:https://example.org:8443/path')
        );
    }

    public function test_a_list_of_values(): void
    {
        $this->assertSame(['value1', 'value2', 'value3'], ConsoleHelper::stringToArray('value1,value2,value3'));
    }

    public function test_other_delimiters(): void
    {
        $this->assertSame(['a' => '1', 'b' => '2'], ConsoleHelper::stringToArray('a=1;b=2', '=', ';'));
    }

    public function test_array_to_string(): void
    {
        $this->assertSame('one,two,three', ConsoleHelper::arrayToString(['one', 'two', 'three']));
        $this->assertSame('one:1,two:2', ConsoleHelper::arrayToString(['one' => 1, 'two' => 2]));
    }

    public function test_nested_arrays_are_skipped_when_converting_to_a_string(): void
    {
        $this->assertSame('a:1', ConsoleHelper::arrayToString(['a' => 1, 'nested' => ['x' => 'y']]));
    }

    public function test_the_conversion_round_trips(): void
    {
        $array = ['item1' => 'value1', 'item2' => 'value2'];

        $this->assertSame($array, ConsoleHelper::stringToArray(ConsoleHelper::arrayToString($array)));
    }

    public function test_a_missing_string_does_not_reach_the_regular_expression(): void
    {
        // preg_split(null) would be a deprecation in PHP 8.1+
        set_error_handler(function (int $level, string $message): never {
            throw new \ErrorException($message, 0, $level);
        });

        try {
            $this->assertSame([], ConsoleHelper::stringToArray(null));
        } finally {
            restore_error_handler();
        }
    }

    public function test_an_item_delimiter_with_a_special_meaning_in_regular_expressions_is_taken_literally(): void
    {
        $this->assertSame(['a' => '1', 'b' => '2'], ConsoleHelper::stringToArray('a:1.b:2', ':', '.'));
        $this->assertSame(['a' => '1', 'b' => '2'], ConsoleHelper::stringToArray('a:1|b:2', ':', '|'));
    }

    public function test_nested_arrays_are_skipped_but_the_items_after_them_stay(): void
    {
        $this->assertSame('a:1,b:2', ConsoleHelper::arrayToString(['a' => 1, 'nested' => ['x' => 'y'], 'b' => 2]));
    }
}
