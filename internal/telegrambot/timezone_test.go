package telegrambot

import "testing"

func TestTelegramTimezoneParserRejectsTrailingGarbage(t *testing.T) {
	valid := []string{
		"Asia/Tehran",
		"UTC",
		"+03:30",
		"UTC+03:30",
		"-12:00",
		"+14:00",
		"UTC-05:00",
	}
	for _, tz := range valid {
		loc, err := ParseTimezone(tz)
		if err != nil || loc == nil {
			t.Fatalf("expected timezone %q to be valid, got err=%v loc=%v", tz, err, loc)
		}
	}

	invalid := []string{
		"+03:30:bogus",
		"UTC+03:30extra",
		"Asia/Tehran:extra",
		"+25:00",
		"-13:00",
		"+14:30",
		"+03:60",
		"+3:30",
		"Local",
		"Not/A_Zone",
	}
	for _, tz := range invalid {
		if loc, err := ParseTimezone(tz); err == nil {
			t.Fatalf("expected timezone %q to be rejected, but got loc=%v", tz, loc)
		}
	}
}
