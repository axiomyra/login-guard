# Login Guard

Spots password guessing, password spraying and impossible travel in a stream of logins. Plain JavaScript, no libraries.

**Try it:** https://axiomyra.github.io/login-guard/

## Use it in your code

```js
const { Guard } = require('./login-guard.js');

const guard = new Guard();
const result = guard.check({ time: 0, user: 'sam', ip: '192.0.2.4', city: 'London', ok: true });
// 'allowed', 'failed', 'blocked', or an alert with a type and a reason
```

## Test it

```
node test.js
```

In the tests, over 200 made-up hours with 202,409 logins, it caught all 600 attacks and stopped no normal logins. All test data is made up.

## Limits

The logins are made up and the attacks follow the patterns the rules look for, so real results will be lower. Real attackers go slower and use many addresses, and offices often share one address. Use it for learning, not as your only protection.

## Licence

MIT. Made by [Axiomyra](https://www.axiomyra.workers.dev).
