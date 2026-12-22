// Reads logins one at a time and raises an alert when they look like an attack. No libraries.
// Three rules: password guessing, password spraying and impossible travel.
const LoginGuard = (() => {
  const rng = seed => () => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const CITIES = { Karachi: [24.86, 67.01], Lahore: [31.55, 74.34], Dubai: [25.2, 55.27], London: [51.51, -0.13], Toronto: [43.65, -79.38], Sydney: [-33.87, 151.21], Nairobi: [-1.29, 36.82], Singapore: [1.35, 103.82] };
  const km = (a, b) => { const R = Math.PI / 180, [p, q] = [CITIES[a], CITIES[b]], h = Math.sin((q[0] - p[0]) * R / 2) ** 2 + Math.cos(p[0] * R) * Math.cos(q[0] * R) * Math.sin((q[1] - p[1]) * R / 2) ** 2; return 12742 * Math.asin(Math.sqrt(h)); };

  class Guard {
    constructor({ guesses = 6, guessWindow = 60, users = 6, sprayWindow = 120, maxSpeed = 900 } = {}) { this.set = { guesses, guessWindow, users, sprayWindow, maxSpeed }; this.fails = new Map(); this.last = new Map(); this.blocked = new Set(); this.alerts = []; }

    // e: { time (seconds), user, ip, city, ok }. Returns 'allowed', 'failed', 'blocked' or an alert object.
    check(e) {
      const S = this.set;
      if (this.blocked.has(e.ip)) return 'blocked';
      if (!e.ok) {
        const list = (this.fails.get(e.ip) || []).filter(f => e.time - f.time <= Math.max(S.guessWindow, S.sprayWindow)); list.push(e); this.fails.set(e.ip, list);
        if (list.filter(f => f.user === e.user && e.time - f.time <= S.guessWindow).length >= S.guesses) return this.alert('Password guessing', e, `${S.guesses} wrong passwords for ${e.user} within ${S.guessWindow} seconds`);
        if (new Set(list.filter(f => e.time - f.time <= S.sprayWindow).map(f => f.user)).size >= S.users) return this.alert('Password spraying', e, `one address tried ${S.users} different accounts within ${S.sprayWindow} seconds`);
        return 'failed';
      }
      const was = this.last.get(e.user);
      if (was && was.city !== e.city) { const far = km(was.city, e.city), hours = Math.max(1e-9, (e.time - was.time) / 3600); if (far / hours > S.maxSpeed) return this.alert('Impossible travel', e, `${e.user}: ${was.city} to ${e.city}, ${Math.round(far).toLocaleString('en')} km in ${Math.round(hours * 60)} minutes`); }
      this.last.set(e.user, e); return 'allowed';
    }
    alert(type, e, why) { this.blocked.add(e.ip); const a = { type, why, time: e.time, ip: e.ip, user: e.user, city: e.city }; this.alerts.push(a); return a; }
  }

  // One made-up hour of logins, including normal typing mistakes. The addresses are ranges reserved for examples.
  // Each event has `attack`: '' for a normal login, or the name of the attack it belongs to.
  function hour(seed = 1, { people = 60, logins = 900, attacks = true } = {}) {
    const r = rng(seed), names = Object.keys(CITIES), pick = a => a[Math.floor(r() * a.length)], events = [];
    const users = Array.from({ length: people }, (_, i) => ({ user: 'user' + String(i + 1).padStart(2, '0'), ip: '192.0.2.' + (i + 1), city: pick(names) }));
    for (let n = 0; n < logins;) { const u = pick(users), time = r() * 3500; if (r() < 0.05) { events.push({ time, ...u, ok: false, attack: '' }); n++; } events.push({ time: time + 8, ...u, ok: true, attack: '' }); n++; }
    if (attacks) {
      const a = pick(users), ip1 = '203.0.113.7', ip2 = '198.51.100.9', ip3 = '203.0.113.50', at1 = 700 + r() * 300, at2 = 1700 + r() * 300, at3 = 2800 + r() * 300, c1 = pick(names), c2 = pick(names);
      for (let i = 0; i < 60; i++) events.push({ time: at1 + i * 3, user: a.user, ip: ip1, city: c1, ok: false, attack: 'Password guessing' });
      for (let i = 0; i < 50; i++) events.push({ time: at2 + i * 5, user: users[i % people].user, ip: ip2, city: c2, ok: false, attack: 'Password spraying' });
      const b = pick(users.filter(u => u !== a)), far = names.reduce((x, y) => km(b.city, y) > km(b.city, x) ? y : x);
      events.push({ time: at3, ...b, ok: true, attack: '' }, { time: at3 + 420, user: b.user, ip: ip3, city: far, ok: true, attack: 'Impossible travel' });
    }
    return events.sort((p, q) => p.time - q.time);
  }
  return { Guard, hour, km, CITIES };
})();
if (typeof module !== 'undefined') module.exports = LoginGuard;
