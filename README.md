# Apple SHLD Solver

Reverse-engineered Python solver for Apple's **SHLD (Shield)** challenge-response protection used on `iforgot.apple.com`.

## How It Works

Apple's SHLD uses a **SHA-384 proof-of-work** challenge to verify clients:

1. **GET** `/iforgot/shld/work/v2/q` — Server sends a challenge
2. **Solve** — Find `nonce` where `SHA-384(salt + str(nonce)) == challenge`
3. **POST** `/iforgot/shld/work/v2/q` — Submit solution
4. **Cookie** — Server sets `iforgot_shld_bt_ck` on success

### Challenge Structure

```json
{
  "challenge": "hex_hash_to_match",
  "algorithm": "SHA-384",
  "salt": "hex_salt_string",
  "challenge_version": 2,
  "timeout": 3000,
  "X": "server_key",
  "t": 1798056068.854,
  "signature": "challenge_signature"
}
```

### Response Cookie Format

```
token_id | timestamp | fcf_encrypted_data | verification_hash
```

## Installation

```bash
pip install aiohttp
```

## Usage

### Quick — Full Flow

```python
import asyncio, aiohttp
from shld import SHLD

async def main():
    async with aiohttp.ClientSession() as session:
        shld = SHLD(session)
        cookie, sstt = await shld.run()
        print(f"cookie: {cookie}")
        print(f"sstt: {sstt}")

asyncio.run(main())
```

### With Proxy

```python
async with aiohttp.ClientSession(proxy="http://user:pass@host:port") as session:
    shld = SHLD(session)
    cookie, sstt = await shld.run()
```

### With Existing Session

```python
# use your existing session — cookies carry over
shld = SHLD(self.session)
result = await shld.run()
if result:
    cookie, sstt = result
# self.session.cookie_jar now has: iforgot_shld_bt_m, iforgot_shld_bt_ck
```

### Step by Step

```python
async with aiohttp.ClientSession() as session:
    shld = SHLD(session)
    await shld.init()                       # GET /password/verify/appleid -> cookies
    await shld.verify()                     # GET /shld-verify
    ch = await shld.fetch()                 # GET challenge
    sol = shld.solve(ch)                    # SHA-384 brute force
    cookie = await shld.submit(ch, sol)     # POST solution -> bt_ck cookie
    sstt = await shld.get_sstt()            # GET sstt token
```

### Offline Solve (No Network)

```python
from shld import SHLD

data = {
    "challenge": "4262ceaf...",
    "algorithm": "SHA-384",
    "salt": "dfc91e7a...",
}

shld = SHLD(None)
sol = shld.solve(data)
print(sol)  # {"number": 116621, "took": 113, "ok": True}
```

## Bot Score (jsa)

The `jsa` field contains a bot-detection score:

| Score | Risk Level | Meaning |
|-------|-----------|---------|
| 0     | LOW       | Clean human |
| < 30  | LOW       | Likely human |
| < 70  | MEDIUM    | Suspicious |
| >= 70 | HIGH      | Likely bot |

### Signal Flags

| Flag | Signal | Severity |
|------|--------|----------|
| `w`  | WebDriver detected | 9 |
| `h`  | Headless browser | 8 |
| `s`  | Selenium signatures | 8 |
| `p`  | PhantomJS signatures | 7 |
| `b`  | Known bot signature | 9 |
| `S`  | Screen inconsistency | 6 |
| `a`  | Missing browser APIs | 6 |
| `u`  | Suspicious user agent | 5 |
| `P`  | Fingerprint too perfect | 3 |
| `c`  | Generic canvas | 4 |
| `l`  | Timezone/language mismatch | 5 |

Default: `score=0, flags=[]` (clean human).

## Disclaimer

For **educational and authorized security testing purposes only**.
