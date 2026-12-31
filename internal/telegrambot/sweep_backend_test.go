package telegrambot

import "testing"

func TestSweepTelegramSettingsValidation(t *testing.T) {
	valid := Settings{
		BotToken:   "123456:abcdefghijklmnopqrstuvwxyz",
		ChatIDs:    []string{"-1001234567890"},
		APIBaseURL: "https://api.telegram.org",
	}
	if err := Validate(valid); err != nil {
		t.Fatal(err)
	}
	valid.ChatIDs = []string{"@channel"}
	if err := Validate(valid); err == nil {
		t.Fatal("expected non-numeric chat id rejection")
	}
	valid.ChatIDs = []string{"123456789"}
	valid.APIBaseURL = "http://example.com"
	if err := Validate(valid); err == nil {
		t.Fatal("expected non-loopback http API URL rejection")
	}
	if _, _, err := ParseClock("9:00"); err == nil {
		t.Fatal("expected strict HH:MM rejection")
	}
}
