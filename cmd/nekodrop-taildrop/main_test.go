package main

import (
	"reflect"
	"testing"

	"github.com/zheznanohana/nekodrop-plugin-taildrop/internal/taildrop"
)

func TestParseArgsIgnoresUnknownFlags(t *testing.T) {
	args := []string{
		"--address", "192.168.1.10",
		"--unknown-flag", "ignored",
		"--name=MyPC",
		"--folder", `C:\Users\Test\Downloads`,
		"--prefix", "24",
		"--future-bool",
		"--data", `C:\Users\Test\AppData\Local\nekodrop\plugins\taildrop`,
	}
	got := parseArgs(args)
	want := taildrop.Options{
		Address:    "192.168.1.10",
		DeviceName: "MyPC",
		SaveFolder: `C:\Users\Test\Downloads`,
		Prefix:     24,
		DataFolder: `C:\Users\Test\AppData\Local\nekodrop\plugins\taildrop`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseArgs() = %+v, want %+v", got, want)
	}
}
