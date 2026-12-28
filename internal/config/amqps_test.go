package config

import "testing"

func TestAMQPSListenConfigAndValidation(t *testing.T) {
	t.Setenv("NOCTAXRIS_AZ_LISTEN", "127.0.0.1:4599")
	t.Setenv("NOCTAXRIS_AZ_AMQP_LISTEN", "127.0.0.1:5672")
	t.Setenv("NOCTAXRIS_AZ_DATA_ROOT", t.TempDir())
	t.Setenv("NOCTAXRIS_AZ_ROOT_CLIENT_ID", "cid")
	t.Setenv("NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN", "tok")
	t.Setenv("NOCTAXRIS_AZ_DOCKER_HOST", "")
	t.Setenv(EnvAllowNonLoopbackListen, "")
	t.Setenv("NOCTAXRIS_AZ_AMQPS_LISTEN", "")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AMQPSListenAddr != DefaultAMQPSListenAddr {
		t.Fatalf("default amqps listen %q", cfg.AMQPSListenAddr)
	}
	if err := ValidateAMQPSListenSecurity(Config{AMQPSListenAddr: "0.0.0.0:5671"}); err == nil {
		t.Fatal("non-loopback amqps accepted without allow")
	}
	if err := ValidateAMQPSListenSecurity(Config{AMQPSListenAddr: "0.0.0.0:5671", AllowNonLoopbackListen: true}); err != nil {
		t.Fatal(err)
	}
	for _, off := range []string{"off", "disabled", "none", "-", ""} {
		if err := ValidateAMQPSListenSecurity(Config{AMQPSListenAddr: off}); err != nil {
			t.Fatalf("disabled %q rejected: %v", off, err)
		}
	}
	if !AMQPSDisabled("off") || !AMQPSDisabled("DISABLED") || AMQPSDisabled("127.0.0.1:5671") {
		t.Fatal("AMQPSDisabled")
	}
	t.Setenv("NOCTAXRIS_AZ_AMQPS_LISTEN", "0.0.0.0:5671")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("non-loopback amqps env accepted without allow")
	}
	t.Setenv(EnvAllowNonLoopbackListen, "1")
	cfg, err = LoadFromEnv()
	if err != nil || cfg.AMQPSListenAddr != "0.0.0.0:5671" {
		t.Fatalf("allowed amqps: %+v %v", cfg, err)
	}
}
