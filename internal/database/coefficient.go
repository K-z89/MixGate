package database

import (
	"context"
	"fmt"
	"math"
	"time"

	"mixgate/internal/models"
)

const MaxTrafficCoefficient = 10.0

func NormalizeTrafficCoefficient(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 1
	}
	if v > MaxTrafficCoefficient {
		return MaxTrafficCoefficient
	}
	return v
}

func ValidTrafficCoefficient(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 && v <= MaxTrafficCoefficient
}

func gamingFactorOf(tun models.Tunnel) int {
	if !tun.Enabled || !tun.Config.GamingStability {
		return 1
	}
	if tun.Config.GamingDupFactor == 3 {
		return 3
	}
	return 2
}

type gamingFactorSource struct {
	factor int
	name   string
}

func (s *Store) InvalidateCoefficientCache() {
	s.coeffMu.Lock()
	s.coeffCache = nil
	s.coeffAt = time.Time{}
	s.coeffMu.Unlock()
}

func (s *Store) inboundGamingFactors(ctx context.Context) (map[int64]gamingFactorSource, error) {
	s.coeffMu.Lock()
	if s.coeffCache != nil && time.Since(s.coeffAt) < 5*time.Second {
		cached := s.coeffCache
		s.coeffMu.Unlock()
		return cached, nil
	}
	s.coeffMu.Unlock()
	tunnels, err := s.ListTunnels(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]gamingFactorSource)
	for _, tun := range tunnels {
		factor := gamingFactorOf(tun)
		if factor <= 1 {
			continue
		}
		for _, link := range tun.Inbounds {
			if cur, ok := out[link.InboundID]; !ok || factor > cur.factor {
				out[link.InboundID] = gamingFactorSource{factor: factor, name: tun.Name}
			}
		}
	}
	s.coeffMu.Lock()
	s.coeffCache = out
	s.coeffAt = time.Now()
	s.coeffMu.Unlock()
	return out, nil
}

func applyCoefficient(inb *models.Inbound, factors map[int64]gamingFactorSource) {
	base := NormalizeTrafficCoefficient(inb.TrafficCoefficient)
	inb.TrafficCoefficient = base
	inb.EffectiveCoefficient = base
	inb.CoefficientSource = ""
	if src, ok := factors[inb.ID]; ok && src.factor > 1 {
		inb.EffectiveCoefficient = base * float64(src.factor)
		inb.CoefficientSource = fmt.Sprintf("gaming_x%d:%s", src.factor, src.name)
	}
}

func (s *Store) PopulateInboundCoefficients(ctx context.Context, inbounds []models.Inbound) error {
	if len(inbounds) == 0 {
		return nil
	}
	factors, err := s.inboundGamingFactors(ctx)
	if err != nil {
		return err
	}
	for i := range inbounds {
		applyCoefficient(&inbounds[i], factors)
	}
	return nil
}

func (s *Store) PopulateInboundCoefficient(ctx context.Context, inb *models.Inbound) error {
	if inb == nil {
		return nil
	}
	list := []models.Inbound{*inb}
	if err := s.PopulateInboundCoefficients(ctx, list); err != nil {
		return err
	}
	*inb = list[0]
	return nil
}

func (s *Store) EffectiveCoefficientForInbound(ctx context.Context, inboundID int64) (float64, error) {
	if inboundID <= 0 {
		return 1, nil
	}
	var base float64
	err := s.queryRow(ctx, "SELECT traffic_coefficient FROM inbounds WHERE id = ?", inboundID).Scan(&base)
	if err != nil {
		return 1, err
	}
	inb := models.Inbound{ID: inboundID, TrafficCoefficient: base}
	if err := s.PopulateInboundCoefficient(ctx, &inb); err != nil {
		return NormalizeTrafficCoefficient(base), err
	}
	return inb.EffectiveCoefficient, nil
}

func scaleBytesByCoefficient(raw int64, coefficient float64) int64 {
	if raw <= 0 {
		return 0
	}
	eff := coefficient
	if math.IsNaN(eff) || math.IsInf(eff, 0) || eff <= 0 {
		eff = 1
	}
	scaled := math.Round(float64(raw) * eff)
	if scaled >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(scaled)
}

func saturatingAddInt64(a, b int64) int64 {
	if a > 0 && b > math.MaxInt64-a {
		return math.MaxInt64
	}
	if a < 0 && b < math.MinInt64-a {
		return math.MinInt64
	}
	return a + b
}

func clampCounter(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
