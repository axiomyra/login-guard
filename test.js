// node test.js
const assert = require('assert'), L = require('./login-guard.js');
const run = events => { const g = new L.Guard(), out = events.map(e => g.check(e)); return { g, out }; };

assert(Math.abs(L.km('London', 'Sydney') - 16990) < 60, 'distance is wrong');
// two typing mistakes and then the right password: no alert
assert.strictEqual(run([0, 5, 10].map((time, i) => ({ time, user: 'a', ip: '192.0.2.1', city: 'London', ok: i === 2 }))).g.alerts.length, 0);
// six wrong passwords spread over an hour: no alert
assert.strictEqual(run([0, 1, 2, 3, 4, 5].map(i => ({ time: i * 600, user: 'a', ip: '192.0.2.1', city: 'London', ok: false }))).g.alerts.length, 0);
// London to Dubai with a normal flight in between: no alert
assert.strictEqual(run([{ time: 0, user: 'a', ip: '1', city: 'London', ok: true }, { time: 8 * 3600, user: 'a', ip: '2', city: 'Dubai', ok: true }]).g.alerts.length, 0);

let caught = 0, wrong = 0, logins = 0; const hours = 200;
for (let seed = 1; seed <= hours; seed++) {
  const events = L.hour(seed), { g, out } = run(events); logins += events.length;
  const types = new Set(g.alerts.map(a => a.type)); caught += types.size;
  out.forEach((o, i) => { if ((typeof o === 'object' || o === 'blocked') && !events[i].attack) wrong++; });
  assert.strictEqual(run(L.hour(seed, { attacks: false })).g.alerts.length, 0, 'alert on a quiet hour');
}
console.log(`${hours} made-up hours, ${logins.toLocaleString('en')} logins: ${caught} of ${hours * 3} attacks caught, ${wrong} normal logins stopped by mistake`);
assert.strictEqual(caught, hours * 3); assert.strictEqual(wrong, 0);
console.log('login-guard: all tests passed');
