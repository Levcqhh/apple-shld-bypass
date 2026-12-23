import hashlib, time, json, asyncio, aiohttp

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

class SHLD:
    def __init__(self, session: aiohttp.ClientSession):
        self.session = session
        self.base = "https://iforgot.apple.com"
        self.ep = f"{self.base}/iforgot/shld/work/v2/q"
        self.page_h = {
            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "accept-language": "en-US,en;q=0.9",
            "upgrade-insecure-requests": "1",
            "user-agent": UA,
        }
        self.api_h = {
            "accept": "*/*",
            "accept-language": "en-US,en;q=0.9",
            "user-agent": UA,
        }

    async def init(self):
        h = self.page_h
        async with self.session.get(f"{self.base}/password/verify/appleid", headers=h) as r:
            if r.status == 503:
                return "IP or Account SPAM"
            r.raise_for_status()
            return None

    async def verify(self):
        h = self.page_h
        async with self.session.get(
            f"{self.base}/shld-verify?returnUrl=%2Fpassword%2Fverify%2Fappleid&a=1&js=%2Fiforgot%2Fshld%2Fv2%2Fverify.js",
            headers=h
        ) as r:
            r.raise_for_status()
            return r.status

    async def fetch(self, score=0):
        h = self.api_h
        async with self.session.get(f"{self.ep}?jr={score}", headers=h) as r:
            r.raise_for_status()
            return await r.json(content_type=None)

    def solve(self, data):
        salt, ch = data["salt"], data["challenge"]
        algo = {"SHA-384": "sha384", "SHA-256": "sha256", "SHA-512": "sha512"}[data.get("algorithm", "SHA-384")]
        t = time.perf_counter()
        for n in range(1_000_000):
            if hashlib.new(algo, (salt + str(n)).encode()).hexdigest() == ch:
                return {"number": n, "took": int((time.perf_counter() - t) * 1000), "ok": True}
        return {"number": n, "took": int((time.perf_counter() - t) * 1000), "ok": False}

    async def submit(self, data, sol, score=0, flags=None):
        body = {**data}
        body["number"] = sol["number"]
        body["took"] = sol["took"]
        body["flagskv"] = {"patSkip": True}
        body["jsa"] = {"s": score, "f": flags if flags is not None else (["S", "P"] if score >= 70 else [])}
        h = {**self.api_h, "content-type": "text/plain;charset=UTF-8"}
        async with self.session.post(f"{self.ep}?jr={score}", headers=h, data=json.dumps(body)) as r:
            for c in r.cookies.values():
                if c.key == "iforgot_shld_bt_ck":
                    return c.value
            return None

    async def get_sstt(self):
        h = self.page_h
        async with self.session.get(f"{self.base}/password/verify/appleid", headers=h) as r:
            r.raise_for_status()
            txt = await r.text()
            return txt.split(',"sstt":"')[1].split('"')[0]

    async def run(self, score=0, flags=None):
        err = await self.init()
        if err:
            return None
        await self.verify()
        ch = await self.fetch(score)
        sol = self.solve(ch)
        cookie = await self.submit(ch, sol, score, flags)
        sstt = await self.get_sstt()
        return cookie, sstt

