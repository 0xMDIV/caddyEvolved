package api

import (
	"context"
	"time"
)

// startNeverBan detects the protected addresses before the first render
// and keeps them current: local addresses and SSH sessions every minute,
// the home address every ten minutes. A change of server, LAN or home
// rewrites the firewall file.
func (s *Server) startNeverBan(ctx context.Context) {
	if s.NeverBan == nil {
		return
	}
	s.Bans.SetGuard(s.NeverBan)
	s.NeverBan.Refresh(ctx, false)
	s.NeverBan.OnStableChange(func() {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		_ = s.resyncSites(rctx, "Never-Ban: Adressen des Servers/Anschlusses geändert")
	})
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for i := 0; ; i++ {
			s.NeverBan.Refresh(ctx, i%10 == 0)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}
