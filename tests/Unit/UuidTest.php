<?php

declare(strict_types=1);

namespace NiklasSchmitt\Saml2\Tests\Unit;

use NiklasSchmitt\Saml2\Helpers\Uuid;
use PHPUnit\Framework\TestCase;

class UuidTest extends TestCase
{
    private function time(string $microtime): \DateTimeImmutable
    {
        $time = \DateTimeImmutable::createFromFormat('U.u', $microtime);
        self::assertInstanceOf(\DateTimeImmutable::class, $time);

        return $time;
    }

    public function test_uuid7_is_a_rfc9562_version_7_identifier(): void
    {
        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            Uuid::uuid7()
        );
    }

    public function test_uuid7_is_monotonic_within_the_same_millisecond(): void
    {
        $time = $this->time('1735689600.123000');

        $previous = Uuid::uuid7($time);

        for ($i = 0; $i < 50; $i++) {
            $next = Uuid::uuid7($time);

            self::assertGreaterThan(0, strcmp($next, $previous));
            $previous = $next;
        }
    }

    public function test_uuid7_carries_the_given_timestamp(): void
    {
        $time = $this->time('1735689600.456000');

        $hex = str_replace('-', '', Uuid::uuid7($time));

        self::assertSame(sprintf('%012x', (int) $time->format('Uv')), substr($hex, 0, 12));
    }

    public function test_uuid7_sorts_by_time(): void
    {
        $a = Uuid::uuid7($this->time('1735689600.100000'));
        $b = Uuid::uuid7($this->time('1735689600.200000'));
        $c = Uuid::uuid7($this->time('1735689601.000000'));

        self::assertGreaterThan(0, strcmp($b, $a));
        self::assertGreaterThan(0, strcmp($c, $b));
    }

    public function test_uuid7_is_unique(): void
    {
        $uuids = [];

        for ($i = 0; $i < 2000; $i++) {
            $uuids[] = Uuid::uuid7();
        }

        self::assertCount(2000, array_unique($uuids));
    }

    /** Presets what the generator remembers of the previous call, so that the next identifier is predictable. */
    private function remember(int $milliseconds, string $random): void
    {
        $reflection = new \ReflectionClass(Uuid::class);
        $reflection->getProperty('lastTimestampMs')->setValue(null, (string) $milliseconds);
        $reflection->getProperty('lastRandom')->setValue(null, $random);
    }

    /** The identifier a UUIDv7 of $milliseconds and the 10 random bytes $random has (version and variant bits set), built independently. */
    private function expected(int $milliseconds, string $random): string
    {
        $hex = sprintf('%012x', $milliseconds) . bin2hex($random);
        $hex[12] = '7';
        $hex[16] = dechex((hexdec($hex[16]) & 0x3) | 0x8);

        return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20, 12);
    }

    public function test_within_the_same_millisecond_the_random_part_counts_up(): void
    {
        $time = $this->time('1735689600.123000');
        $milliseconds = (int) $time->format('Uv');

        $this->remember($milliseconds, "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99");

        self::assertSame($this->expected($milliseconds, "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x9a"), Uuid::uuid7($time));
        self::assertSame($this->expected($milliseconds, "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x9b"), Uuid::uuid7($time));
    }

    public function test_the_counter_carries_into_the_next_byte(): void
    {
        $time = $this->time('1735689600.123000');
        $milliseconds = (int) $time->format('Uv');

        $this->remember($milliseconds, "\x00\x00\x00\x00\x00\x00\x00\x00\x01\xff");

        self::assertSame($this->expected($milliseconds, "\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00"), Uuid::uuid7($time));
    }

    public function test_the_counter_carries_through_all_bytes_up_to_the_first(): void
    {
        $time = $this->time('1735689600.123000');
        $milliseconds = (int) $time->format('Uv');

        $this->remember($milliseconds, "\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff");

        self::assertSame($this->expected($milliseconds, "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"), Uuid::uuid7($time));
    }

    public function test_a_new_millisecond_starts_with_fresh_random_bytes(): void
    {
        $time = $this->time('1735689600.123000');
        $this->remember((int) $time->format('Uv') - 1, str_repeat("\x00", 10));

        $uuid = Uuid::uuid7($time);

        self::assertSame(sprintf('%012x', (int) $time->format('Uv')), substr(str_replace('-', '', $uuid), 0, 12));
        self::assertNotSame($this->expected((int) $time->format('Uv'), str_repeat("\x00", 9) . "\x01"), $uuid, 'not a counter, random');
        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $uuid);
    }

    public function test_the_version_and_variant_bits_are_set_over_any_random_bytes(): void
    {
        $time = $this->time('1735689600.123000');
        $milliseconds = (int) $time->format('Uv');

        foreach (["\x00", "\x0f", "\xf0", "\x3f", "\xc0", "\xfe"] as $byte) {
            // the bytes that become the version and variant nibbles are the 7th and 9th of the identifier
            $random = str_repeat($byte, 10);
            $this->remember($milliseconds, $random);
            $uuid = Uuid::uuid7($time);

            self::assertSame($this->expected($milliseconds, $this->increment($random)), $uuid);
        }
    }

    private function increment(string $bytes): string
    {
        for ($i = 9; $i >= 0; --$i) {
            $value = ord($bytes[$i]) + 1;
            $bytes[$i] = chr($value & 0xff);

            if ($value <= 0xff) {
                break;
            }
        }

        return $bytes;
    }

    public function test_when_the_counter_is_exhausted_the_next_identifier_is_newer(): void
    {
        $now = (int) (microtime(true) * 1000);
        $this->remember($now, str_repeat("\xff", 10));
        $time = \DateTimeImmutable::createFromFormat('U.u', sprintf('%.6F', $now / 1000));

        $uuid = Uuid::uuid7($time);

        $milliseconds = hexdec(substr(str_replace('-', '', $uuid), 0, 12));
        self::assertGreaterThanOrEqual($now, $milliseconds);
        self::assertLessThan($now + 2000, $milliseconds);
        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $uuid);
    }

    public function test_without_a_time_the_current_time_in_milliseconds_is_used(): void
    {
        $before = (int) (microtime(true) * 1000);

        $milliseconds = hexdec(substr(str_replace('-', '', Uuid::uuid7()), 0, 12));

        $after = (int) (microtime(true) * 1000);
        self::assertGreaterThanOrEqual($before, $milliseconds);
        self::assertLessThanOrEqual($after, $milliseconds);
    }
}
