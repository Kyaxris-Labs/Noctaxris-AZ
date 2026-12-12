package config

import (
	"net"
	"strings"
	"testing"
)

func TestLoadFromEnvIMDSTrustedCIDR(t *testing.T) {
	t.Setenv("NOCTAXRIS_AZ_LISTEN", "127.0.0.1:4599")
	t.Setenv("NOCTAXRIS_AZ_AMQP_LISTEN", "127.0.0.1:5672")
	t.Setenv("NOCTAXRIS_AZ_DATA_ROOT", t.TempDir())
	t.Setenv("NOCTAXRIS_AZ_ROOT_CLIENT_ID", "cid")
	t.Setenv("NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN", "tok")
	t.Setenv("NOCTAXRIS_AZ_DOCKER_HOST", "")
	t.Setenv("NOCTAXRIS_AZ_DOCKER_CERT_PATH", "")
	t.Setenv(EnvAllowNonLoopbackListen, "")
	t.Setenv(EnvCloudHosts, "")
	t.Setenv("NOCTAXRIS_AZ_CLOUD_HOSTS_LISTEN", "")
	t.Setenv(EnvIMDSTrustedCIDR, "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IMDSTrustedCIDRs != nil {
		t.Fatalf("default trusted CIDRs = %#v", cfg.IMDSTrustedCIDRs)
	}

	t.Setenv(EnvIMDSTrustedCIDR, "   ")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.IMDSTrustedCIDRs) != 0 {
		t.Fatalf("blank trusted CIDRs = %#v", cfg.IMDSTrustedCIDRs)
	}

	t.Setenv(EnvIMDSTrustedCIDR, "10.8.0.0/16, 192.168.5.0/24")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.IMDSTrustedCIDRs) != 2 {
		t.Fatalf("len=%d", len(cfg.IMDSTrustedCIDRs))
	}
	if got := cfg.IMDSTrustedCIDRs[0].String(); got != "10.8.0.0/16" {
		t.Fatalf("first CIDR %s", got)
	}
	if got := cfg.IMDSTrustedCIDRs[1].String(); got != "192.168.5.0/24" {
		t.Fatalf("second CIDR %s", got)
	}
	if !cfg.IMDSTrustedCIDRs[0].Contains(net.ParseIP("10.8.1.4").To4()) {
		t.Fatal("10.8.1.4 not inside 10.8.0.0/16")
	}
	if cfg.IMDSTrustedCIDRs[0].Contains(net.ParseIP("192.168.1.9").To4()) {
		t.Fatal("192.168.1.9 matched 10.8.0.0/16")
	}

	t.Setenv(EnvIMDSTrustedCIDR, "10.0.0.0/8, 10.8.0.0/16")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.IMDSTrustedCIDRs) != 2 {
		t.Fatalf("len=%d", len(cfg.IMDSTrustedCIDRs))
	}
	if got := cfg.IMDSTrustedCIDRs[0].String(); got != "10.0.0.0/8" {
		t.Fatalf("first CIDR %s", got)
	}
	if got := cfg.IMDSTrustedCIDRs[1].String(); got != "10.8.0.0/16" {
		t.Fatalf("10.8.0.0/16 parse got %s", got)
	}

	for _, bad := range []string{"0.0.0.0/0", "::/0", "10.8.0.0/16,0.0.0.0/0", "10.0.0.0/8,::/0"} {
		t.Setenv(EnvIMDSTrustedCIDR, bad)
		_, err := LoadFromEnv()
		if err == nil {
			t.Fatalf("LoadFromEnv accepted %q", bad)
		}
		msg := err.Error()
		if !strings.Contains(msg, EnvIMDSTrustedCIDR) || !strings.Contains(msg, "must not match every address") {
			t.Fatalf("LoadFromEnv(%q) error = %v", bad, err)
		}
	}

	for _, bad := range []string{"10.8.0.1", "not-a-cidr", "10.8.0.0/16,not-a-cidr", "10.8.0.0/16,10.8.0.1"} {
		t.Setenv(EnvIMDSTrustedCIDR, bad)
		_, err := LoadFromEnv()
		if err == nil {
			t.Fatalf("LoadFromEnv accepted %q", bad)
		}
		if !strings.Contains(err.Error(), "10.8.0.1") && !strings.Contains(err.Error(), "not-a-cidr") {
			t.Fatalf("LoadFromEnv(%q) error = %v", bad, err)
		}
	}
}
