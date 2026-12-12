package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientComputeCRUD(t *testing.T) {
	quotas := map[string]ProviderQuotaReport{}
	providers := map[string]ComputeProviderStatus{}
	targets := map[string]ComputeTarget{}
	images := map[string]GoldenImage{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SPIFFE-ID") != "spiffe://vakhta.internal/human/john" {
			http.Error(w, "missing spiffe header", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/compute/quotas/"):
			key := strings.TrimPrefix(r.URL.Path, "/v1/compute/quotas/")
			switch r.Method {
			case http.MethodPut:
				var cfg ProviderQuotaConfig
				if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				rep := ProviderQuotaReport{Config: cfg, IsCustom: true}
				quotas[key] = rep
				_ = json.NewEncoder(w).Encode(rep)
			case http.MethodGet:
				rep, ok := quotas[key]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(rep)
			case http.MethodDelete:
				delete(quotas, key)
				w.WriteHeader(http.StatusOK)
			}
		case r.URL.Path == "/v1/compute/quotas" && r.Method == http.MethodGet:
			out := make([]ProviderQuotaReport, 0, len(quotas))
			for _, q := range quotas {
				out = append(out, q)
			}
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasPrefix(r.URL.Path, "/v1/compute/providers/"):
			key := strings.TrimPrefix(r.URL.Path, "/v1/compute/providers/")
			switch r.Method {
			case http.MethodPut:
				var cfg ComputeProviderConfig
				if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				st := ComputeProviderStatus{
					Provider:            cfg.Provider,
					Enabled:             cfg.Enabled,
					ConfiguredInOpenBao: true,
					DriverActive:        cfg.Enabled,
					OpenBaoKVMount:      cfg.OpenBaoKVMount,
					OpenBaoKVPath:       cfg.OpenBaoKVPath,
					Settings:            cfg.Settings,
				}
				providers[key] = st
				_ = json.NewEncoder(w).Encode(st)
			case http.MethodGet:
				st, ok := providers[key]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(st)
			case http.MethodDelete:
				delete(providers, key)
				w.WriteHeader(http.StatusOK)
			}
		case strings.HasPrefix(r.URL.Path, "/v1/compute/targets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/compute/targets/")
			switch r.Method {
			case http.MethodPut:
				var tgt ComputeTarget
				if err := json.NewDecoder(r.Body).Decode(&tgt); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				targets[id] = tgt
				_ = json.NewEncoder(w).Encode(tgt)
			case http.MethodGet:
				tgt, ok := targets[id]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(tgt)
			case http.MethodDelete:
				delete(targets, id)
				w.WriteHeader(http.StatusOK)
			}
		case strings.HasPrefix(r.URL.Path, "/v1/compute/images/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/compute/images/")
			switch r.Method {
			case http.MethodPut:
				var img GoldenImage
				if err := json.NewDecoder(r.Body).Decode(&img); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				images[id] = img
				_ = json.NewEncoder(w).Encode(img)
			case http.MethodGet:
				img, ok := images[id]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(img)
			case http.MethodDelete:
				delete(images, id)
				w.WriteHeader(http.StatusOK)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := New(Config{
		Endpoint: srv.URL,
		SpiffeID: "spiffe://vakhta.internal/human/john",
	})
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	ctx := context.Background()

	vcpus := uint32(16)
	rep, err := cli.PutQuota(ctx, ProviderQuotaConfig{
		Provider:              "gce",
		Enabled:               true,
		MaxConcurrentLeases:   2,
		MaxDailyProvisions:    10,
		MaxTTLSecs:            7200,
		DailyBudgetUSDCents:   2500,
		MonthlyBudgetUSDCents: 15000,
		MaxVCPUsPerInstance:   &vcpus,
		AllowedRegions:        []string{"us-east4"},
		AllowedInstanceTypes:  []string{"c3d-standard-8"},
	})
	if err != nil || !rep.IsCustom || rep.Config.MaxConcurrentLeases != 2 {
		t.Fatalf("PutQuota failed: %+v err=%v", rep, err)
	}

	prov, err := cli.PutProvider(ctx, ComputeProviderConfig{
		Provider:       "gce",
		Enabled:        true,
		OpenBaoKVMount: "secret",
		OpenBaoKVPath:  "vakhta/gcp",
		Settings:       map[string]string{"project_id": "demo"},
	})
	if err != nil || !prov.DriverActive {
		t.Fatalf("PutProvider failed: %+v err=%v", prov, err)
	}

	tgt, err := cli.PutTarget(ctx, ComputeTarget{
		TargetID:         "framie",
		Tier:             "mycelium",
		Endpoint:         "10.77.0.2",
		Port:             22,
		DefaultPrincipal: "vakhta-builder",
		Enabled:          true,
	})
	if err != nil || tgt.Endpoint != "10.77.0.2" {
		t.Fatalf("PutTarget failed: %+v err=%v", tgt, err)
	}

	img, err := cli.PutGoldenImage(ctx, GoldenImage{
		ImageID:          "gce-cvm-v1",
		Provider:         "gce",
		Arch:             "x86_64-linux",
		Description:      "GCE Confidential VM image",
		ProviderImageURI: "projects/demo/global/images/cvm-v1",
		Provenance: ImageProvenance{
			FlakeRef: "github:johnrichardrinehart/vakhta",
			DrvPath:  "/nix/store/aaa-cvm.drv",
		},
	})
	if err != nil || img.ImageID != "gce-cvm-v1" {
		t.Fatalf("PutGoldenImage failed: %+v err=%v", img, err)
	}
}
