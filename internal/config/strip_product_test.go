package config

import "testing"

func TestStripProductHelpersDefaultAndOn(t *testing.T) {
	t.Setenv(EnvStripProduct, "")
	t.Setenv(EnvOrganization, "")
	if StripProductEnabled() {
		t.Fatal("default off")
	}
	if OpsPathPrefix() != productOpsPathPrefix || ReadyPath() != productOpsPathPrefix+"/ready" {
		t.Fatalf("default ops paths: %s %s", OpsPathPrefix(), ReadyPath())
	}
	if OIDCLabPathPrefix() != productOpsPathPrefix+"/oidc-lab" {
		t.Fatalf("default oidc-lab %s", OIDCLabPathPrefix())
	}
	if LabDisplayName() != "Contoso" || OrganizationName() != "Contoso" || OrganizationDomain() != "contoso.onmicrosoft.com" {
		t.Fatalf("display %q org %q domain %q", LabDisplayName(), OrganizationName(), OrganizationDomain())
	}
	if LabCACommonName() != productLabCACN || LabCAOrganization() != productLabCAOrg {
		t.Fatalf("ca %q / %q", LabCACommonName(), LabCAOrganization())
	}
	cfg := Config{}
	if cfg.OpsPathPrefix() != productOpsPathPrefix || cfg.LabDisplayName() != "Contoso" {
		t.Fatalf("cfg default %+v", cfg)
	}

	t.Setenv(EnvStripProduct, "1")
	if !StripProductEnabled() {
		t.Fatal("strip on")
	}
	if OpsPathPrefix() != labOpsPathPrefix || ReadyPath() != labOpsPathPrefix+"/ready" {
		t.Fatalf("strip ops paths: %s %s", OpsPathPrefix(), ReadyPath())
	}
	if OIDCLabPathPrefix() != labOpsPathPrefix+"/oidc-lab" {
		t.Fatalf("strip oidc-lab %s", OIDCLabPathPrefix())
	}
	if got := OIDCLabPathPrefixes(); len(got) != 2 || got[0] != productOpsPathPrefix+"/oidc-lab" || got[1] != labOpsPathPrefix+"/oidc-lab" {
		t.Fatalf("both prefixes %v", got)
	}
	if LabDisplayName() != "Contoso" {
		t.Fatalf("strip display %q", LabDisplayName())
	}
	if LabCACommonName() != stripLabCACN || LabCAOrganization() != stripLabCAOrg {
		t.Fatalf("strip ca %q / %q", LabCACommonName(), LabCAOrganization())
	}
	cfg.StripProduct = true
	if cfg.HealthPath() != labOpsPathPrefix+"/health" ||
		cfg.ReadyPath() != labOpsPathPrefix+"/ready" ||
		cfg.VersionPath() != labOpsPathPrefix+"/version" ||
		cfg.OIDCLabPathPrefix() != labOpsPathPrefix+"/oidc-lab" ||
		cfg.LabDisplayName() != "Contoso" {
		t.Fatalf("cfg strip %+v paths %s %s %s %s", cfg, cfg.HealthPath(), cfg.ReadyPath(), cfg.VersionPath(), cfg.OIDCLabPathPrefix())
	}

	t.Setenv(EnvStripProduct, "true")
	if !StripProductEnabled() {
		t.Fatal("true should enable")
	}
	t.Setenv(EnvStripProduct, "")
}

func TestLoadFromEnvStripProduct(t *testing.T) {
	t.Setenv("NOCTAXRIS_AZ_LISTEN", "127.0.0.1:4599")
	t.Setenv("NOCTAXRIS_AZ_AMQP_LISTEN", "127.0.0.1:5672")
	t.Setenv("NOCTAXRIS_AZ_DATA_ROOT", t.TempDir())
	t.Setenv("NOCTAXRIS_AZ_ROOT_CLIENT_ID", "cid")
	t.Setenv("NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN", "tok")
	t.Setenv("NOCTAXRIS_AZ_DOCKER_HOST", "")
	t.Setenv(EnvStripProduct, "")
	t.Setenv(EnvOrganization, "Northbeam Systems")
	cfg, err := LoadFromEnv()
	if err != nil || cfg.StripProduct {
		t.Fatalf("default strip: %+v %v", cfg, err)
	}
	if cfg.Organization != "Northbeam Systems" || cfg.OrganizationName() != "Northbeam Systems" || cfg.OrganizationDomain() != "northbeamsystems.onmicrosoft.com" {
		t.Fatalf("organization: %+v display=%q domain=%q", cfg, cfg.OrganizationName(), cfg.OrganizationDomain())
	}
	t.Setenv(EnvStripProduct, "1")
	cfg, err = LoadFromEnv()
	if err != nil || !cfg.StripProduct {
		t.Fatalf("strip on: %+v %v", cfg, err)
	}
}

func TestOrganizationNameNormalization(t *testing.T) {
	t.Setenv(EnvOrganization, "  Northwind   Logistics \n")
	if got := OrganizationName(); got != "Northwind   Logistics" {
		t.Fatalf("organization name %q", got)
	}
	if got := OrganizationDomain(); got != "northwindlogistics.onmicrosoft.com" {
		t.Fatalf("domain %q", got)
	}
	t.Setenv(EnvOrganization, "---")
	if got := OrganizationName(); got != "---" {
		t.Fatalf("symbols display %q", got)
	}
	if got := OrganizationDomain(); got != "contoso.onmicrosoft.com" {
		t.Fatalf("symbols domain fallback %q", got)
	}
}
