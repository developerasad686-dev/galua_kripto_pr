import os
import hashlib
import itertools


class GaloisMathError(Exception):
    pass


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def poly_clean(p: list[int], mod: int) -> list[int]:
    res = [c % mod for c in p]
    while len(res) > 1 and res[-1] == 0:
        res.pop()
    return res


def poly_add(a: list[int], b: list[int], mod: int) -> list[int]:
    length = max(len(a), len(b))
    res = [(a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0) for i in range(length)]
    return poly_clean(res, mod)


def poly_sub(a: list[int], b: list[int], mod: int) -> list[int]:
    length = max(len(a), len(b))
    res = [(a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0) for i in range(length)]
    return poly_clean(res, mod)


def poly_mul(a: list[int], b: list[int], mod: int) -> list[int]:
    res = [0] * (len(a) + len(b) - 1)
    for i, ca in enumerate(a):
        for j, cb in enumerate(b):
            res[i + j] = (res[i + j] + ca * cb) % mod
    return poly_clean(res, mod)


def poly_divmod(a: list[int], b: list[int], mod: int) -> tuple[list[int], list[int]]:
    a = poly_clean(a, mod)
    b = poly_clean(b, mod)
    if b == [0]:
        raise GaloisMathError("Nol ko'phadga bo'lish mumkin emas.")
    if len(a) < len(b):
        return [0], a

    quotient = [0] * (len(a) - len(b) + 1)
    rem = list(a)
    inv_lead = pow(b[-1], -1, mod)

    while len(rem) >= len(b) and rem != [0]:
        deg_diff = len(rem) - len(b)
        coef = (rem[-1] * inv_lead) % mod
        quotient[deg_diff] = coef
        for i in range(len(b)):
            rem[deg_diff + i] = (rem[deg_diff + i] - coef * b[i]) % mod
        rem = poly_clean(rem, mod)
    return poly_clean(quotient, mod), rem


def poly_egcd(a: list[int], b: list[int], mod: int):
    steps = []
    r0, r1 = poly_clean(a, mod), poly_clean(b, mod)
    s0, s1 = [1], [0]
    t0, t1 = [0], [1]

    while r1 != [0]:
        q, r2 = poly_divmod(r0, r1, mod)
        s2 = poly_sub(s0, poly_mul(q, s1, mod), mod)
        t2 = poly_sub(t0, poly_mul(q, t1, mod), mod)
        steps.append({
            "q": poly_to_str(q),
            "r": poly_to_str(r2),
            "s": poly_to_str(s2),
            "t": poly_to_str(t2)
        })
        r0, r1 = r1, r2
        s0, s1 = s1, s2
        t0, t1 = t1, t2

    if r0 != [0] and r0[-1] != 1:
        inv = pow(r0[-1], -1, mod)
        r0 = [(c * inv) % mod for c in r0]
        s0 = [(c * inv) % mod for c in s0]
        t0 = [(c * inv) % mod for c in t0]
    return r0, s0, t0, steps


def is_irreducible(poly: list[int], p: int) -> bool:
    poly = poly_clean(poly, p)
    n = len(poly) - 1
    if n < 1:
        return False
    if n == 1:
        return True
    x_poly = [0, 1]
    curr = list(x_poly)
    for _ in range(1, n // 2 + 1):
        res = [1]
        base = curr
        exp = p
        while exp > 0:
            if exp & 1:
                _, res = poly_divmod(poly_mul(res, base, p), poly, p)
            _, base = poly_divmod(poly_mul(base, base, p), poly, p)
            exp >>= 1
        curr = res
        diff = poly_sub(curr, x_poly, p)
        g, _, _, _ = poly_egcd(poly, diff, p)
        if len(g) > 1:
            return False
    return True


def poly_to_str(coeffs: list[int]) -> str:
    terms = []
    for deg in range(len(coeffs) - 1, -1, -1):
        c = coeffs[deg]
        if c == 0:
            continue
        if deg == 0:
            terms.append(f"{c}")
        elif deg == 1:
            terms.append("x" if c == 1 else f"{c}x")
        else:
            terms.append(f"x^{deg}" if c == 1 else f"{c}x^{deg}")
    return " + ".join(terms) if terms else "0"


def str_to_poly(expr: str, p: int) -> list[int]:
    expr = expr.strip().replace(" ", "")
    if not expr or expr == "0":
        return [0]
    if "," in expr:
        return poly_clean([int(x) for x in expr.split(",")], p)

    expr = expr.replace("-", "+-")
    parts = [pt for pt in expr.split("+") if pt]
    poly_dict = {}
    for pt in parts:
        if "x" not in pt:
            poly_dict[0] = poly_dict.get(0, 0) + int(pt)
        else:
            c_part, _, d_part = pt.partition("x")
            coef = -1 if c_part == "-" else (1 if c_part == "" else int(c_part))
            deg = 1 if d_part == "" else int(d_part.replace("^", ""))
            poly_dict[deg] = poly_dict.get(deg, 0) + coef
    max_deg = max(poly_dict.keys())
    res = [poly_dict.get(i, 0) % p for i in range(max_deg + 1)]
    return poly_clean(res, p)


class GaloisFieldEngine:
    """Umumiy GF(p^n) Galua maydoni, AES-128, Reed-Solomon va ECC/ECDH dvigateli"""

    def __init__(self, p: int, n: int = 1, mod_poly_str: str = ""):
        if not is_prime(p):
            raise GaloisMathError(f"p={p} tub son emas!")
        if n < 1:
            raise GaloisMathError("Daraja n >= 1 bo'lishi shart.")
        self.p = p
        self.n = n
        self.order = p ** n

        if n == 1:
            self.mod_poly = [0, 1]
        else:
            if not mod_poly_str:
                irreds = self.find_irreducible_polys(limit=1)
                self.mod_poly = str_to_poly(irreds[0]["poly"], p)
            else:
                self.mod_poly = str_to_poly(mod_poly_str, p)
                if len(self.mod_poly) - 1 != n:
                    raise GaloisMathError(f"Ko'phad darajasi {n} ga teng bo'lishi kerak!")
                if not is_irreducible(self.mod_poly, p):
                    raise GaloisMathError(f"'{poly_to_str(self.mod_poly)}' GF({p}) ustida keltirilmaydigan emas!")

    def parse_element(self, raw: str) -> list[int]:
        if self.n == 1:
            return [int(raw.strip()) % self.p]
        poly = str_to_poly(raw, self.p)
        _, rem = poly_divmod(poly, self.mod_poly, self.p)
        return rem

    def format_element(self, el: list[int]) -> dict:
        el = poly_clean(el, self.p)
        padded = el + [0] * (self.n - len(el))
        int_val = sum(c * (self.p ** i) for i, c in enumerate(padded))
        return {
            "poly": poly_to_str(el),
            "vector": padded,
            "int": int_val,
            "hex": hex(int_val) if self.p == 2 else None
        }

    def _raw_mul(self, a: list[int], b: list[int]) -> list[int]:
        prod = poly_mul(a, b, self.p)
        if self.n == 1:
            return prod
        _, rem = poly_divmod(prod, self.mod_poly, self.p)
        return rem

    def operate(self, a_str: str, b_str: str, op: str) -> dict:
        a = self.parse_element(a_str)
        steps = [f"Maydon: GF({self.p}^{self.n})" + (f", Modul P(x) = {poly_to_str(self.mod_poly)}" if self.n > 1 else "")]
        steps.append(f"A = {poly_to_str(a)}")

        if op == "inv":
            if a == [0]:
                raise GaloisMathError("0 elementining teskarisi mavjud emas.")
            if self.n == 1:
                inv_val = pow(a[0], -1, self.p)
                res = [inv_val]
                steps.append(f"Kengaytirilgan Yevklid: {a[0]} * {inv_val} ≡ 1 (mod {self.p})")
            else:
                _, s, _, egcd_steps = poly_egcd(a, self.mod_poly, self.p)
                res = s
                steps.append("Kengaytirilgan Yevklid algoritmi bosqichlari:")
                for st in egcd_steps:
                    steps.append(f"  q = {st['q']} | r = {st['r']} | s = {st['s']}")
            return {"result": self.format_element(res), "steps": steps}

        if op == "pow":
            exp = int(b_str.strip())
            steps.append(f"Daraja k = {exp}")
            res = [1]
            base = list(a)
            if exp < 0:
                base = self.parse_element(self.operate(a_str, "", "inv")["result"]["poly"])
                exp = abs(exp)
            while exp > 0:
                if exp & 1:
                    res = self._raw_mul(res, base)
                base = self._raw_mul(base, base)
                exp >>= 1
            steps.append(f"Binar darajaga ko'tarish natijasi: {poly_to_str(res)}")
            return {"result": self.format_element(res), "steps": steps}

        b = self.parse_element(b_str)
        steps.append(f"B = {poly_to_str(b)}")

        if op == "add":
            res = poly_add(a, b, self.p)
            steps.append(f"Koeffitsiyentlarni mod {self.p} bo'yicha qo'shish: {poly_to_str(res)}")
        elif op == "sub":
            res = poly_sub(a, b, self.p)
            steps.append(f"Koeffitsiyentlarni mod {self.p} bo'yicha ayirish: {poly_to_str(res)}")
        elif op == "mul":
            raw_prod = poly_mul(a, b, self.p)
            steps.append(f"Oddiy ko'paytma: {poly_to_str(raw_prod)}")
            if self.n > 1:
                q, res = poly_divmod(raw_prod, self.mod_poly, self.p)
                steps.append(f"P(x) ga bo'lgandagi qoldiq: {poly_to_str(res)} (bo'linma: {poly_to_str(q)})")
            else:
                res = raw_prod
        elif op == "div":
            inv_b = self.parse_element(self.operate(b_str, "", "inv")["result"]["poly"])
            steps.append(f"B^(-1) = {poly_to_str(inv_b)}")
            res = self._raw_mul(a, inv_b)
            steps.append(f"A * B^(-1) = {poly_to_str(res)}")
        else:
            raise GaloisMathError("Noma'lum amal.")

        return {"result": self.format_element(res), "steps": steps}

    def find_irreducible_polys(self, limit: int = 15) -> list[dict]:
        if self.n == 1:
            return [{"poly": f"x - {i}", "vector": [(-i) % self.p, 1], "primitive": True} for i in range(1, self.p)]

        found = []
        for coeffs in itertools.product(range(self.p), repeat=self.n):
            poly = list(coeffs) + [1]
            if is_irreducible(poly, self.p):
                is_prim = self._check_primitive_poly(poly)
                found.append({
                    "poly": poly_to_str(poly),
                    "vector": poly,
                    "primitive": is_prim
                })
                if len(found) >= limit:
                    break
        return found

    def _check_primitive_poly(self, poly: list[int]) -> bool:
        target_order = (self.p ** self.n) - 1
        x = [0, 1]
        curr = [1]
        for k in range(1, target_order + 1):
            _, curr = poly_divmod(poly_mul(curr, x, self.p), poly, self.p)
            if curr == [1]:
                return k == target_order
        return False

    def generate_cayley_tables(self) -> dict:
        if self.order > 32:
            raise GaloisMathError("Kayli jadvali vizualizatsiyasi uchun maydon tartibi p^n <= 32 bo'lishi kerak.")

        elements = []
        for coeffs in itertools.product(range(self.p), repeat=self.n):
            el = poly_clean(list(coeffs), self.p)
            elements.append(el)
        elements.sort(key=lambda e: sum(c * (self.p ** i) for i, c in enumerate(e)))

        labels = [poly_to_str(e) for e in elements]
        add_table = []
        mul_table = []

        for a in elements:
            add_row, mul_row = [], []
            for b in elements:
                add_row.append(poly_to_str(poly_add(a, b, self.p)))
                mul_row.append(poly_to_str(self._raw_mul(a, b)))
            add_table.append(add_row)
            mul_table.append(mul_row)

        return {
            "labels": labels,
            "add_table": add_table,
            "mul_table": mul_table
        }

    def generate_visual_data(self, generator_str: str = "x") -> dict:
        if self.order > 256:
            raise GaloisMathError("Grafik vizualizatsiya uchun maydon tartibi p^n <= 256 bo'lishi kerak.")

        all_elements = []
        for coeffs in itertools.product(range(self.p), repeat=self.n):
            el = poly_clean(list(coeffs), self.p)
            if el != [0]:
                all_elements.append(el)
        all_elements.sort(key=lambda e: sum(c * (self.p ** i) for i, c in enumerate(e)))

        gen = self.parse_element(generator_str)
        if gen == [0]:
            gen = all_elements[1] if len(all_elements) > 1 else all_elements[0]

        orbit = []
        curr = [1]
        seen = set()
        for k in range(self.order):
            val = self.format_element(curr)["int"]
            orbit.append({"k": k, "int": val, "poly": poly_to_str(curr)})
            if val in seen and k > 0:
                break
            seen.add(val)
            curr = self._raw_mul(curr, gen)

        order_counts = {}
        for el in all_elements:
            c = [1]
            for step in range(1, self.order):
                c = self._raw_mul(c, el)
                if c == [1]:
                    order_counts[step] = order_counts.get(step, 0) + 1
                    break

        heatmap = []
        if self.order <= 32:
            zero_included = [[0]] + all_elements
            for a in zero_included:
                row = [self.format_element(self._raw_mul(a, b))["int"] for b in zero_included]
                heatmap.append(row)

        return {
            "order": self.order,
            "generator": poly_to_str(gen),
            "orbit": orbit,
            "order_distribution": [{"order": k, "count": v} for k, v in sorted(order_counts.items())],
            "heatmap": heatmap
        }

    # --- AES S-BOX ---
    def generate_aes_sbox(self) -> dict:
        if not (self.p == 2 and self.n == 8):
            raise GaloisMathError("AES S-Box faqat GF(2^8) maydoni uchun quriladi (p=2, n=8).")

        def affine_transform(byte_val: int) -> int:
            c = 0x63
            res = 0
            for i in range(8):
                bit = (
                    ((byte_val >> i) & 1)
                    ^ ((byte_val >> ((i + 4) % 8)) & 1)
                    ^ ((byte_val >> ((i + 5) % 8)) & 1)
                    ^ ((byte_val >> ((i + 6) % 8)) & 1)
                    ^ ((byte_val >> ((i + 7) % 8)) & 1)
                    ^ ((c >> i) & 1)
                )
                res |= (bit << i)
            return res

        sbox = [0] * 256
        fixed_points = []
        opposite_fixed_points = []

        for x in range(256):
            if x == 0:
                inv_el = [0]
            else:
                el = poly_clean([(x >> bit) & 1 for bit in range(8)], 2)
                _, inv_el, _, _ = poly_egcd(el, self.mod_poly, 2)
            inv_int = self.format_element(inv_el)["int"]
            s_val = affine_transform(inv_int)
            sbox[x] = s_val

            if s_val == x:
                fixed_points.append(hex(x))
            if s_val == (x ^ 0xFF):
                opposite_fixed_points.append(hex(x))

        matrix_16x16 = [
            [f"{sbox[r * 16 + c]:02X}" for c in range(16)]
            for r in range(16)
        ]

        hamming_weights = []
        bit_flip_matrix = [[0] * 8 for _ in range(8)]
        for x in range(256):
            y1 = sbox[x]
            for in_bit in range(8):
                y2 = sbox[x ^ (1 << in_bit)]
                diff = y1 ^ y2
                hamming_weights.append(bin(diff).count("1"))
                for out_bit in range(8):
                    if (diff >> out_bit) & 1:
                        bit_flip_matrix[in_bit][out_bit] += 1

        avg_avalanche = round(sum(hamming_weights) / len(hamming_weights), 4)
        sac_probabilities = [
            [round(bit_flip_matrix[i][j] / 256, 3) for j in range(8)]
            for i in range(8)
        ]

        return {
            "mod_poly": poly_to_str(self.mod_poly),
            "sbox_flat": sbox,
            "matrix": matrix_16x16,
            "fixed_points": fixed_points,
            "opposite_fixed_points": opposite_fixed_points,
            "avg_avalanche_bits": avg_avalanche,
            "sac_matrix": sac_probabilities
        }

    # --- AES MIXCOLUMNS ---
    def aes_mix_columns(self, state_hex_list: list[str], inverse: bool = False) -> dict:
        if not (self.p == 2 and self.n == 8):
            raise GaloisMathError("AES MixColumns faqat GF(2^8) maydoni uchun ishlaydi (p=2, n=8).")
        if len(state_hex_list) != 16:
            raise GaloisMathError("State matritsasi aniq 16 ta baytdan iborat bo'lishi kerak.")

        bytes_in = []
        for h in state_hex_list:
            val = int(h.strip(), 16)
            if not (0 <= val <= 255):
                raise GaloisMathError(f"Noto'g'ri bayt qiymati: {h}")
            bytes_in.append(val)

        forward_matrix = [
            [0x02, 0x03, 0x01, 0x01],
            [0x01, 0x02, 0x03, 0x01],
            [0x01, 0x01, 0x02, 0x03],
            [0x03, 0x01, 0x01, 0x02],
        ]
        inverse_matrix = [
            [0x0E, 0x0B, 0x0D, 0x09],
            [0x09, 0x0E, 0x0B, 0x0D],
            [0x0D, 0x09, 0x0E, 0x0B],
            [0x0B, 0x0D, 0x09, 0x0E],
        ]
        mds = inverse_matrix if inverse else forward_matrix

        def gf_mul_byte(a: int, b: int) -> int:
            pa = [(a >> i) & 1 for i in range(8)]
            pb = [(b >> i) & 1 for i in range(8)]
            return self.format_element(self._raw_mul(pa, pb))["int"]

        input_grid = [[bytes_in[c * 4 + r] for c in range(4)] for r in range(4)]
        output_grid = [[0] * 4 for _ in range(4)]
        detailed_steps = []

        for c in range(4):
            col_in = [input_grid[r][c] for r in range(4)]
            for r in range(4):
                terms = []
                acc = 0
                for k in range(4):
                    m_val = mds[r][k]
                    s_val = col_in[k]
                    prod = gf_mul_byte(m_val, s_val)
                    acc ^= prod
                    terms.append(f"({m_val:02X} • {s_val:02X} = {prod:02X})")
                output_grid[r][c] = acc
                if c == 0:
                    detailed_steps.append(f"S'[{r},0] = " + " ⊕ ".join(terms) + f" = {acc:02X}")

        flat_out = [f"{output_grid[r][c]:02X}" for c in range(4) for r in range(4)]
        diff_bits = sum(bin(bytes_in[i] ^ int(flat_out[i], 16)).count("1") for i in range(16))

        return {
            "mode": "InvMixColumns" if inverse else "MixColumns",
            "mod_poly": poly_to_str(self.mod_poly),
            "mds_matrix": [[f"{x:02X}" for x in row] for row in mds],
            "input_matrix": [[f"{input_grid[r][c]:02X}" for c in range(4)] for r in range(4)],
            "output_matrix": [[f"{output_grid[r][c]:02X}" for c in range(4)] for r in range(4)],
            "flat_out": flat_out,
            "col0_steps": detailed_steps,
            "changed_bits": diff_bits
        }

    # --- AES-128 ENCRYPT TRACE ---
    def aes_128_encrypt_trace(self, plaintext_hex: list[str], key_hex: list[str]) -> dict:
        if not (self.p == 2 and self.n == 8):
            raise GaloisMathError("AES-128 faqat GF(2^8) maydoni uchun ishlaydi (p=2, n=8).")
        if len(plaintext_hex) != 16 or len(key_hex) != 16:
            raise GaloisMathError("Plaintext va Key har biri aniq 16 baytdan (Hex) iborat bo'lishi kerak.")

        pt = [int(x.strip(), 16) for x in plaintext_hex]
        key = [int(x.strip(), 16) for x in key_hex]
        for b in pt + key:
            if not (0 <= b <= 255):
                raise GaloisMathError(f"Noto'g'ri bayt qiymati: {hex(b)}")

        sbox = self.generate_aes_sbox()["sbox_flat"]

        def gf_mul_byte(a: int, b: int) -> int:
            pa = [(a >> i) & 1 for i in range(8)]
            pb = [(b >> i) & 1 for i in range(8)]
            return self.format_element(self._raw_mul(pa, pb))["int"]

        rcon_dynamic = [1]
        for _ in range(9):
            rcon_dynamic.append(gf_mul_byte(rcon_dynamic[-1], 0x02))

        w = [key[4 * i : 4 * i + 4] for i in range(4)]
        for i in range(4, 44):
            temp = list(w[i - 1])
            if i % 4 == 0:
                temp = temp[1:] + temp[:1]
                temp = [sbox[b] for b in temp]
                temp[0] ^= rcon_dynamic[(i // 4) - 1]
            w.append([w[i - 4][j] ^ temp[j] for j in range(4)])

        round_keys = [
            [b for word in w[4 * r : 4 * (r + 1)] for b in word]
            for r in range(11)
        ]

        def to_grid(flat: list[int]) -> list[list[int]]:
            return [[flat[c * 4 + r] for c in range(4)] for r in range(4)]

        def fmt_grid(grid: list[list[int]]) -> list[list[str]]:
            return [[f"{grid[r][c]:02X}" for c in range(4)] for r in range(4)]

        def grid_to_flat(grid: list[list[int]]) -> list[int]:
            return [grid[r][c] for c in range(4) for r in range(4)]

        def add_round_key(grid: list[list[int]], rk_flat: list[int]) -> list[list[int]]:
            rk_grid = to_grid(rk_flat)
            return [[grid[r][c] ^ rk_grid[r][c] for c in range(4)] for r in range(4)]

        def sub_bytes(grid: list[list[int]]) -> list[list[int]]:
            return [[sbox[grid[r][c]] for c in range(4)] for r in range(4)]

        def shift_rows(grid: list[list[int]]) -> list[list[int]]:
            return [grid[r][r:] + grid[r][:r] for r in range(4)]

        def mix_columns(grid: list[list[int]]) -> list[list[int]]:
            mds = [
                [0x02, 0x03, 0x01, 0x01],
                [0x01, 0x02, 0x03, 0x01],
                [0x01, 0x01, 0x02, 0x03],
                [0x03, 0x01, 0x01, 0x02],
            ]
            out = [[0] * 4 for _ in range(4)]
            for c in range(4):
                for r in range(4):
                    out[r][c] = (
                        gf_mul_byte(mds[r][0], grid[0][c])
                        ^ gf_mul_byte(mds[r][1], grid[1][c])
                        ^ gf_mul_byte(mds[r][2], grid[2][c])
                        ^ gf_mul_byte(mds[r][3], grid[3][c])
                    )
            return out

        def bit_diff_from_pt(grid: list[list[int]]) -> int:
            cur = grid_to_flat(grid)
            return sum(bin(pt[i] ^ cur[i]).count("1") for i in range(16))

        rounds_trace = []
        state = to_grid(pt)

        state = add_round_key(state, round_keys[0])
        rounds_trace.append({
            "round": 0,
            "round_key": fmt_grid(to_grid(round_keys[0])),
            "after_sub_bytes": None,
            "after_shift_rows": None,
            "after_mix_columns": None,
            "after_add_round_key": fmt_grid(state),
            "diff_bits": bit_diff_from_pt(state)
        })

        for r in range(1, 11):
            sb = sub_bytes(state)
            sr = shift_rows(sb)
            mc = mix_columns(sr) if r < 10 else None
            pre_ark = mc if r < 10 else sr
            state = add_round_key(pre_ark, round_keys[r])

            rounds_trace.append({
                "round": r,
                "round_key": fmt_grid(to_grid(round_keys[r])),
                "after_sub_bytes": fmt_grid(sb),
                "after_shift_rows": fmt_grid(sr),
                "after_mix_columns": fmt_grid(mc) if mc else None,
                "after_add_round_key": fmt_grid(state),
                "diff_bits": bit_diff_from_pt(state)
            })

        ciphertext_flat = [f"{b:02X}" for b in grid_to_flat(state)]

        return {
            "mod_poly": poly_to_str(self.mod_poly),
            "plaintext": [f"{b:02X}" for b in pt],
            "key": [f"{b:02X}" for b in key],
            "ciphertext": ciphertext_flat,
            "rounds": rounds_trace
        }

    # --- AES-128 DECRYPT TRACE ---
    def aes_128_decrypt_trace(self, ciphertext_hex: list[str], key_hex: list[str]) -> dict:
        if not (self.p == 2 and self.n == 8):
            raise GaloisMathError("AES-128 faqat GF(2^8) maydoni uchun ishlaydi (p=2, n=8).")
        if len(ciphertext_hex) != 16 or len(key_hex) != 16:
            raise GaloisMathError("Ciphertext va Key har biri aniq 16 baytdan (Hex) iborat bo'lishi kerak.")

        ct = [int(x.strip(), 16) for x in ciphertext_hex]
        key = [int(x.strip(), 16) for x in key_hex]
        for b in ct + key:
            if not (0 <= b <= 255):
                raise GaloisMathError(f"Noto'g'ri bayt qiymati: {hex(b)}")

        sbox = self.generate_aes_sbox()["sbox_flat"]
        inv_sbox = [0] * 256
        for idx, val in enumerate(sbox):
            inv_sbox[val] = idx

        def gf_mul_byte(a: int, b: int) -> int:
            pa = [(a >> i) & 1 for i in range(8)]
            pb = [(b >> i) & 1 for i in range(8)]
            return self.format_element(self._raw_mul(pa, pb))["int"]

        rcon_dynamic = [1]
        for _ in range(9):
            rcon_dynamic.append(gf_mul_byte(rcon_dynamic[-1], 0x02))

        w = [key[4 * i : 4 * i + 4] for i in range(4)]
        for i in range(4, 44):
            temp = list(w[i - 1])
            if i % 4 == 0:
                temp = temp[1:] + temp[:1]
                temp = [sbox[b] for b in temp]
                temp[0] ^= rcon_dynamic[(i // 4) - 1]
            w.append([w[i - 4][j] ^ temp[j] for j in range(4)])

        round_keys = [
            [b for word in w[4 * r : 4 * (r + 1)] for b in word]
            for r in range(11)
        ]

        def to_grid(flat: list[int]) -> list[list[int]]:
            return [[flat[c * 4 + r] for c in range(4)] for r in range(4)]

        def fmt_grid(grid: list[list[int]]) -> list[list[str]]:
            return [[f"{grid[r][c]:02X}" for c in range(4)] for r in range(4)]

        def grid_to_flat(grid: list[list[int]]) -> list[int]:
            return [grid[r][c] for c in range(4) for r in range(4)]

        def add_round_key(grid: list[list[int]], rk_flat: list[int]) -> list[list[int]]:
            rk_grid = to_grid(rk_flat)
            return [[grid[r][c] ^ rk_grid[r][c] for c in range(4)] for r in range(4)]

        def inv_shift_rows(grid: list[list[int]]) -> list[list[int]]:
            return [grid[r][-r:] + grid[r][:-r] if r > 0 else list(grid[r]) for r in range(4)]

        def inv_sub_bytes(grid: list[list[int]]) -> list[list[int]]:
            return [[inv_sbox[grid[r][c]] for c in range(4)] for r in range(4)]

        def inv_mix_columns(grid: list[list[int]]) -> list[list[int]]:
            inv_mds = [
                [0x0E, 0x0B, 0x0D, 0x09],
                [0x09, 0x0E, 0x0B, 0x0D],
                [0x0D, 0x09, 0x0E, 0x0B],
                [0x0B, 0x0D, 0x09, 0x0E],
            ]
            out = [[0] * 4 for _ in range(4)]
            for c in range(4):
                for r in range(4):
                    out[r][c] = (
                        gf_mul_byte(inv_mds[r][0], grid[0][c])
                        ^ gf_mul_byte(inv_mds[r][1], grid[1][c])
                        ^ gf_mul_byte(inv_mds[r][2], grid[2][c])
                        ^ gf_mul_byte(inv_mds[r][3], grid[3][c])
                    )
            return out

        def bit_diff_from_ct(grid: list[list[int]]) -> int:
            cur = grid_to_flat(grid)
            return sum(bin(ct[i] ^ cur[i]).count("1") for i in range(16))

        rounds_trace = []
        state = to_grid(ct)

        state = add_round_key(state, round_keys[10])
        rounds_trace.append({
            "step_title": "Boshlang'ich Raund (K_10)",
            "key_index": 10,
            "round_key": fmt_grid(to_grid(round_keys[10])),
            "after_inv_shift_rows": None,
            "after_inv_sub_bytes": None,
            "after_add_round_key": fmt_grid(state),
            "after_inv_mix_columns": None,
            "diff_bits": bit_diff_from_ct(state)
        })

        for r in range(9, 0, -1):
            isr = inv_shift_rows(state)
            isb = inv_sub_bytes(isr)
            ark = add_round_key(isb, round_keys[r])
            imc = inv_mix_columns(ark)
            state = imc

            rounds_trace.append({
                "step_title": f"Deshifrlash Raundi {10 - r} (K_{r})",
                "key_index": r,
                "round_key": fmt_grid(to_grid(round_keys[r])),
                "after_inv_shift_rows": fmt_grid(isr),
                "after_inv_sub_bytes": fmt_grid(isb),
                "after_add_round_key": fmt_grid(ark),
                "after_inv_mix_columns": fmt_grid(imc),
                "diff_bits": bit_diff_from_ct(state)
            })

        isr = inv_shift_rows(state)
        isb = inv_sub_bytes(isr)
        state = add_round_key(isb, round_keys[0])

        rounds_trace.append({
            "step_title": "Yakuniy Raund 10 (K_0)",
            "key_index": 0,
            "round_key": fmt_grid(to_grid(round_keys[0])),
            "after_inv_shift_rows": fmt_grid(isr),
            "after_inv_sub_bytes": fmt_grid(isb),
            "after_add_round_key": fmt_grid(state),
            "after_inv_mix_columns": None,
            "diff_bits": bit_diff_from_ct(state)
        })

        recovered_flat = [f"{b:02X}" for b in grid_to_flat(state)]

        return {
            "mod_poly": poly_to_str(self.mod_poly),
            "ciphertext": [f"{b:02X}" for b in ct],
            "key": [f"{b:02X}" for b in key],
            "recovered_plaintext": recovered_flat,
            "rounds": rounds_trace
        }

    # --- AES-128 ECB / CBC + PKCS#7 ---
    @staticmethod
    def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
        pad_len = block_size - (len(data) % block_size)
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
        if not data or len(data) % block_size != 0:
            raise GaloisMathError("Deshifrlangan ma'lumot uzunligi 16 baytga karrali emas.")
        pad_len = data[-1]
        if pad_len < 1 or pad_len > block_size:
            raise GaloisMathError("Noto'g'ri PKCS#7 padding qiymati (kalit yoki IV xato bo'lishi mumkin).")
        if data[-pad_len:] != bytes([pad_len] * pad_len):
            raise GaloisMathError("PKCS#7 padding baytlari buzilgan.")
        return data[:-pad_len]

    def aes_128_cipher_mode(
        self,
        action: str,
        mode: str,
        input_format: str,
        payload_str: str,
        key_format: str,
        key_str: str,
        iv_hex: str = ""
    ) -> dict:
        if not (self.p == 2 and self.n == 8):
            raise GaloisMathError("AES-128 faqat GF(2^8) maydoni uchun ishlaydi (p=2, n=8).")

        if key_format == "text":
            key_bytes = key_str.encode("utf-8")
            if len(key_bytes) != 16:
                raise GaloisMathError(f"Matn ko'rinishidagi kalit aniq 16 bayt bo'lishi kerak (hozir: {len(key_bytes)} bayt).")
        else:
            parts = key_str.strip().split()
            if len(parts) != 16:
                raise GaloisMathError("Hex ko'rinishidagi kalit aniq 16 bayt bo'lishi kerak.")
            key_bytes = bytes(int(x, 16) for x in parts)

        key_hex_list = [f"{b:02X}" for b in key_bytes]

        mode = mode.upper()
        if mode not in ("ECB", "CBC"):
            raise GaloisMathError("Rejim faqat ECB yoki CBC bo'lishi mumkin.")

        iv_bytes = b"\x00" * 16
        if mode == "CBC":
            if iv_hex.strip():
                iv_parts = iv_hex.strip().split()
                if len(iv_parts) != 16:
                    raise GaloisMathError("IV aniq 16 bayt (Hex) bo'lishi kerak.")
                iv_bytes = bytes(int(x, 16) for x in iv_parts)
            else:
                if action == "decrypt":
                    raise GaloisMathError("CBC rejimida deshifrlash uchun IV kiritilishi shart.")
                iv_bytes = os.urandom(16)

        if action == "encrypt":
            raw_bytes = payload_str.encode("utf-8") if input_format == "text" else bytes(int(x, 16) for x in payload_str.strip().split())
            padded_bytes = self._pkcs7_pad(raw_bytes, 16)
            blocks = [padded_bytes[i : i + 16] for i in range(0, len(padded_bytes), 16)]

            blocks_trace = []
            all_cipher_bytes = bytearray()
            prev_block = iv_bytes

            for idx, blk in enumerate(blocks):
                xor_in = bytes(blk[j] ^ prev_block[j] for j in range(16)) if mode == "CBC" else blk
                hex_in = [f"{b:02X}" for b in xor_in]

                enc_res = self.aes_128_encrypt_trace(hex_in, key_hex_list)
                ct_block = bytes(int(h, 16) for h in enc_res["ciphertext"])
                all_cipher_bytes.extend(ct_block)
                prev_block = ct_block

                blocks_trace.append({
                    "block_index": idx + 1,
                    "padded_hex": " ".join(f"{b:02X}" for b in blk),
                    "after_cbc_xor_hex": " ".join(hex_in) if mode == "CBC" else None,
                    "cipher_hex": " ".join(enc_res["ciphertext"])
                })

            return {
                "action": "encrypt",
                "mode": mode,
                "mod_poly": poly_to_str(self.mod_poly),
                "iv_hex": " ".join(f"{b:02X}" for b in iv_bytes) if mode == "CBC" else None,
                "original_byte_len": len(raw_bytes),
                "padded_byte_len": len(padded_bytes),
                "padded_full_hex": " ".join(f"{b:02X}" for b in padded_bytes),
                "ciphertext_hex": " ".join(f"{b:02X}" for b in all_cipher_bytes),
                "blocks": blocks_trace
            }

        elif action == "decrypt":
            ct_parts = payload_str.strip().split()
            if not ct_parts or len(ct_parts) % 16 != 0:
                raise GaloisMathError("Deshifrlash uchun Ciphertext 16 baytga karrali Hex baytlardan iborat bo'lishi kerak.")
            ct_bytes = bytes(int(x, 16) for x in ct_parts)
            blocks = [ct_bytes[i : i + 16] for i in range(0, len(ct_bytes), 16)]

            blocks_trace = []
            all_padded_plain = bytearray()
            prev_block = iv_bytes

            for idx, blk in enumerate(blocks):
                hex_ct = [f"{b:02X}" for b in blk]
                dec_res = self.aes_128_decrypt_trace(hex_ct, key_hex_list)
                raw_dec_block = bytes(int(h, 16) for h in dec_res["recovered_plaintext"])

                plain_block = bytes(raw_dec_block[j] ^ prev_block[j] for j in range(16)) if mode == "CBC" else raw_dec_block
                all_padded_plain.extend(plain_block)
                prev_block = blk

                blocks_trace.append({
                    "block_index": idx + 1,
                    "cipher_hex": " ".join(hex_ct),
                    "before_cbc_xor_hex": " ".join(dec_res["recovered_plaintext"]) if mode == "CBC" else None,
                    "plain_padded_hex": " ".join(f"{b:02X}" for b in plain_block)
                })

            unpadded_bytes = self._pkcs7_unpad(bytes(all_padded_plain), 16)
            try:
                recovered_text = unpadded_bytes.decode("utf-8")
            except UnicodeDecodeError:
                recovered_text = "(UTF-8 matn emas — faqat Hex ko'rinishda mavjud)"

            return {
                "action": "decrypt",
                "mode": mode,
                "mod_poly": poly_to_str(self.mod_poly),
                "iv_hex": " ".join(f"{b:02X}" for b in iv_bytes) if mode == "CBC" else None,
                "padded_full_hex": " ".join(f"{b:02X}" for b in all_padded_plain),
                "unpadded_hex": " ".join(f"{b:02X}" for b in unpadded_bytes),
                "recovered_text": recovered_text,
                "blocks": blocks_trace
            }
        else:
            raise GaloisMathError("Amal 'encrypt' yoki 'decrypt' bo'lishi kerak.")

    # --- REED-SOLOMON RS(N, K) ---
    def _find_primitive_byte(self) -> int:
        for candidate in range(2, 256):
            poly = [(candidate >> i) & 1 for i in range(8)]
            curr = [1]
            is_prim = True
            for _ in range(1, 255):
                curr = self._raw_mul(curr, poly)
                if curr == [1]:
                    is_prim = False
                    break
            if is_prim:
                return candidate
        raise GaloisMathError("Tanlangan ko'phad uchun primitiv element topilmadi.")

    def rs_encode_and_correct(
        self,
        message_str: str,
        input_format: str = "text",
        nsym: int = 6,
        corrupt_positions: list[int] = None,
        corrupt_values_hex: list[str] = None
    ) -> dict:
        if not (self.p == 2 and self.n == 8):
            raise GaloisMathError("Reed-Solomon moduli GF(2^8) maydonida ishlaydi (p=2, n=8).")
        if nsym < 2 or nsym % 2 != 0 or nsym > 32:
            raise GaloisMathError("Nazorat baytlari soni (2t) 2 dan 32 gacha juft son bo'lishi kerak.")

        if input_format == "text":
            msg_bytes = list(message_str.encode("utf-8"))
        else:
            msg_bytes = [int(x, 16) for x in message_str.strip().split()]

        if not msg_bytes:
            raise GaloisMathError("Axborot bo'sh bo'lishi mumkin emas.")
        if len(msg_bytes) + nsym > 255:
            raise GaloisMathError(f"Umumiy blok uzunligi (K + 2t) 255 baytdan oshmasligi kerak (hozir: {len(msg_bytes) + nsym}).")

        alpha = self._find_primitive_byte()

        def gf_mul(a: int, b: int) -> int:
            if a == 0 or b == 0:
                return 0
            pa = [(a >> i) & 1 for i in range(8)]
            pb = [(b >> i) & 1 for i in range(8)]
            return self.format_element(self._raw_mul(pa, pb))["int"]

        gf_exp = [1] * 512
        gf_log = [0] * 256
        x = 1
        for i in range(1, 255):
            x = gf_mul(x, alpha)
            gf_exp[i] = x
            gf_log[x] = i
        for i in range(255, 512):
            gf_exp[i] = gf_exp[i - 255]

        def gf_inv(a: int) -> int:
            if a == 0:
                raise GaloisMathError("0 ga bo'lish xatosi.")
            return gf_exp[255 - gf_log[a]]

        def rs_poly_mul(p1: list[int], p2: list[int]) -> list[int]:
            res = [0] * (len(p1) + len(p2) - 1)
            for i, c1 in enumerate(p1):
                for j, c2 in enumerate(p2):
                    res[i + j] ^= gf_mul(c1, c2)
            return res

        def rs_poly_eval(poly: list[int], val: int) -> int:
            y = poly[0]
            for c in poly[1:]:
                y = gf_mul(y, val) ^ c
            return y

        gen_poly = [1]
        for i in range(nsym):
            gen_poly = rs_poly_mul(gen_poly, [1, gf_exp[i]])

        padded = msg_bytes + [0] * nsym
        for i in range(len(msg_bytes)):
            coef = padded[i]
            if coef != 0:
                for j in range(1, len(gen_poly)):
                    padded[i + j] ^= gf_mul(gen_poly[j], coef)

        parity_bytes = padded[len(msg_bytes):]
        codeword = msg_bytes + parity_bytes

        received = list(codeword)
        injected_errors = []
        if corrupt_positions:
            for idx_pos, pos in enumerate(corrupt_positions):
                if 0 <= pos < len(received):
                    err_mask = 0xFF
                    if corrupt_values_hex and idx_pos < len(corrupt_values_hex):
                        err_mask = int(corrupt_values_hex[idx_pos], 16) & 0xFF
                    if err_mask == 0:
                        err_mask = 0x5A
                    old_val = received[pos]
                    received[pos] ^= err_mask
                    injected_errors.append({
                        "index": pos,
                        "original": f"{old_val:02X}",
                        "xor_mask": f"{err_mask:02X}",
                        "corrupted": f"{received[pos]:02X}"
                    })

        syndromes = [rs_poly_eval(received, gf_exp[i]) for i in range(nsym)]
        has_error = any(s != 0 for s in syndromes)
        t_max = nsym // 2

        if not has_error:
            return {
                "rs_spec": f"RS({len(codeword)}, {len(msg_bytes)})",
                "t_max": t_max,
                "alpha_hex": f"{alpha:02X}",
                "generator_poly_hex": [f"{c:02X}" for c in gen_poly],
                "original_hex": [f"{b:02X}" for b in msg_bytes],
                "parity_hex": [f"{b:02X}" for b in parity_bytes],
                "codeword_hex": [f"{b:02X}" for b in codeword],
                "received_hex": [f"{b:02X}" for b in received],
                "injected_errors": injected_errors,
                "syndromes_hex": [f"{s:02X}" for s in syndromes],
                "status_msg": "Xatolik aniqlanmadi (Barcha sindromlar 00).",
                "error_locator_hex": ["01"],
                "found_positions": [],
                "corrected_hex": [f"{b:02X}" for b in received],
                "recovered_text": message_str if input_format == "text" else "",
                "success": True
            }

        err_loc = [1]
        old_loc = [1]
        for i in range(nsym):
            delta = syndromes[i]
            for j in range(1, len(err_loc)):
                delta ^= gf_mul(err_loc[-(j + 1)], syndromes[i - j])
            old_loc = old_loc + [0]
            if delta != 0:
                if len(old_loc) > len(err_loc):
                    new_loc = [gf_mul(c, delta) for c in old_loc]
                    old_loc = [gf_mul(c, gf_inv(delta)) for c in err_loc]
                    err_loc = new_loc
                err_loc_len = len(err_loc)
                scaled_old = [gf_mul(c, delta) for c in old_loc]
                diff_len = err_loc_len - len(scaled_old)
                if diff_len > 0:
                    scaled_old = [0] * diff_len + scaled_old
                err_loc = [err_loc[k] ^ scaled_old[k] for k in range(err_loc_len)]

        while len(err_loc) > 1 and err_loc[0] == 0:
            err_loc.pop(0)

        err_count = len(err_loc) - 1
        if err_count > t_max:
            return {
                "rs_spec": f"RS({len(codeword)}, {len(msg_bytes)})",
                "t_max": t_max,
                "alpha_hex": f"{alpha:02X}",
                "generator_poly_hex": [f"{c:02X}" for c in gen_poly],
                "original_hex": [f"{b:02X}" for b in msg_bytes],
                "parity_hex": [f"{b:02X}" for b in parity_bytes],
                "codeword_hex": [f"{b:02X}" for b in codeword],
                "received_hex": [f"{b:02X}" for b in received],
                "injected_errors": injected_errors,
                "syndromes_hex": [f"{s:02X}" for s in syndromes],
                "status_msg": f"Xatolar soni ({err_count}) tuzatish chegarasidan (t={t_max}) oshib ketdi!",
                "error_locator_hex": [f"{c:02X}" for c in err_loc],
                "found_positions": [],
                "corrected_hex": [f"{b:02X}" for b in received],
                "recovered_text": "(Tuzatib bo'lmadi)",
                "success": False
            }

        n_total = len(received)
        err_positions = []
        for i in range(n_total):
            if rs_poly_eval(err_loc, gf_exp[255 - i]) == 0:
                err_positions.append(n_total - 1 - i)

        if len(err_positions) != err_count:
            return {
                "rs_spec": f"RS({len(codeword)}, {len(msg_bytes)})",
                "t_max": t_max,
                "alpha_hex": f"{alpha:02X}",
                "generator_poly_hex": [f"{c:02X}" for c in gen_poly],
                "original_hex": [f"{b:02X}" for b in msg_bytes],
                "parity_hex": [f"{b:02X}" for b in parity_bytes],
                "codeword_hex": [f"{b:02X}" for b in codeword],
                "received_hex": [f"{b:02X}" for b in received],
                "injected_errors": injected_errors,
                "syndromes_hex": [f"{s:02X}" for s in syndromes],
                "status_msg": f"Xatolar tuzatish qobiliyatidan (t={t_max}) ko'p bo'lgani uchun ildizlar mos kelmadi.",
                "error_locator_hex": [f"{c:02X}" for c in err_loc],
                "found_positions": sorted(err_positions),
                "corrected_hex": [f"{b:02X}" for b in received],
                "recovered_text": "(Tuzatib bo'lmadi)",
                "success": False
            }

        s_poly = list(reversed(syndromes))
        omega = rs_poly_mul(s_poly, err_loc)
        omega = omega[len(omega) - nsym:]

        err_loc_prime = []
        deg_loc = len(err_loc) - 1
        for idx, coef in enumerate(err_loc[:-1]):
            power = deg_loc - idx
            err_loc_prime.append(coef if power % 2 == 1 else 0)
        if not err_loc_prime:
            err_loc_prime = [0]

        corrected = list(received)
        for pos in err_positions:
            power_idx = n_total - 1 - pos
            x_inv = gf_exp[255 - power_idx]
            num = rs_poly_eval(omega, x_inv)
            den = rs_poly_eval(err_loc_prime, x_inv)
            if den == 0:
                continue
            magnitude = gf_mul(num, gf_inv(den))
            corrected[pos] ^= magnitude

        post_syndromes = [rs_poly_eval(corrected, gf_exp[i]) for i in range(nsym)]
        is_fixed = all(s == 0 for s in post_syndromes)

        recovered_msg_bytes = bytes(corrected[:len(msg_bytes)])
        try:
            recovered_str = recovered_msg_bytes.decode("utf-8")
        except UnicodeDecodeError:
            recovered_str = "(UTF-8 matn emas)"

        return {
            "rs_spec": f"RS({len(codeword)}, {len(msg_bytes)})",
            "t_max": t_max,
            "alpha_hex": f"{alpha:02X}",
            "generator_poly_hex": [f"{c:02X}" for c in gen_poly],
            "original_hex": [f"{b:02X}" for b in msg_bytes],
            "parity_hex": [f"{b:02X}" for b in parity_bytes],
            "codeword_hex": [f"{b:02X}" for b in codeword],
            "received_hex": [f"{b:02X}" for b in received],
            "injected_errors": injected_errors,
            "syndromes_hex": [f"{s:02X}" for s in syndromes],
            "status_msg": f"Muvaffaqiyatli! {len(err_positions)} ta buzilgan bayt aniqlandi va 100% tiklandi." if is_fixed else "Xatoni to'liq tiklab bo'lmadi.",
            "error_locator_hex": [f"{c:02X}" for c in err_loc],
            "found_positions": sorted(err_positions),
            "corrected_hex": [f"{b:02X}" for b in corrected],
            "recovered_text": recovered_str,
            "success": is_fixed
        }

    # --- ELLIPTIC CURVES (ECC) ---
    def ecc_analyze_and_operate(
        self,
        a: int,
        b: int,
        action_type: str = "scalar",
        px: int = None,
        py: int = None,
        qx: int = None,
        qy: int = None,
        scalar_k: int = 3
    ) -> dict:
        if self.n != 1:
            raise GaloisMathError("ECC moduli tub maydon GF(p) uchun mo'ljallangan (daraja n=1 bo'lishi kerak).")
        if self.p <= 3:
            raise GaloisMathError("ECC uchun tub son p > 3 bo'lishi kerak.")

        p = self.p
        a %= p
        b %= p

        discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
        if discriminant == 0:
            raise GaloisMathError(f"Singulyar egri chiziq! 4a^3 + 27b^2 ≡ 0 (mod {p}). Boshqa a va b tanlang.")

        def is_on_curve(pt) -> bool:
            if pt is None:
                return True
            x, y = pt
            return (y * y) % p == (pow(x, 3, p) + a * x + b) % p

        if p > 257:
            raise GaloisMathError("Barcha nuqtalar grafigi uchun p <= 257 tanlang.")

        qr_map = {}
        for y in range(p):
            val = (y * y) % p
            qr_map.setdefault(val, []).append(y)

        all_points = []
        for x in range(p):
            rhs = (pow(x, 3, p) + a * x + b) % p
            for y in qr_map.get(rhs, []):
                all_points.append([x, y])

        group_order = len(all_points) + 1

        def point_add(P, Q):
            if P is None:
                return Q, "O + Q = Q"
            if Q is None:
                return P, "P + O = P"
            x1, y1 = P
            x2, y2 = Q

            if x1 == x2 and (y1 + y2) % p == 0:
                return None, f"({x1},{y1}) + ({x2},{y2}) = O (Qarama-qarshi nuqtalar)"

            if x1 == x2 and y1 == y2:
                num = (3 * x1 * x1 + a) % p
                den = (2 * y1) % p
                lam = (num * pow(den, -1, p)) % p
                op_desc = f"2P: λ = (3·{x1}² + {a})·(2·{y1})⁻¹ ≡ {lam} (mod {p})"
            else:
                num = (y2 - y1) % p
                den = (x2 - x1) % p
                lam = (num * pow(den, -1, p)) % p
                op_desc = f"P+Q: λ = ({y2} - {y1})·({x2} - {x1})⁻¹ ≡ {lam} (mod {p})"

            x3 = (lam * lam - x1 - x2) % p
            y3 = (lam * (x1 - x3) - y1) % p
            return [x3, y3], f"{op_desc} → ({x3}, {y3})"

        if px is None or py is None:
            if not all_points:
                raise GaloisMathError("Egri chiziqda affin nuqtalar topilmadi.")
            P = all_points[0]
        else:
            P = [px % p, py % p]
            if not is_on_curve(P):
                raise GaloisMathError(f"P({P[0]}, {P[1]}) nuqtasi y² ≡ x³ + {a}x + {b} (mod {p}) egri chizig'ida yotmaydi!")

        steps = [f"Egri chiziq: y² ≡ x³ + {a}x + {b} (mod {p}) | Diskriminant Δ = {discriminant} ≠ 0"]
        steps.append(f"Guruh tartibi #E(GF({p})) = {group_order} (jumladan O cheksizlik nuqtasi)")
        steps.append(f"Boshlang'ich nuqta P = ({P[0]}, {P[1]})")

        trace_points = [{"label": "1P", "point": P}]
        result_point = P

        if action_type == "add":
            if qx is None or qy is None:
                Q = all_points[1] if len(all_points) > 1 else P
            else:
                Q = [qx % p, qy % p]
                if not is_on_curve(Q):
                    raise GaloisMathError(f"Q({Q[0]}, {Q[1]}) nuqtasi egri chiziqda yotmaydi!")
            steps.append(f"Ikkinchi nuqta Q = ({Q[0]}, {Q[1]})")
            res, desc = point_add(P, Q)
            steps.append(desc)
            result_point = res
            trace_points = [
                {"label": "P", "point": P},
                {"label": "Q", "point": Q},
                {"label": "P+Q", "point": res}
            ]
        else:
            if scalar_k < 1:
                raise GaloisMathError("Skalyar k >= 1 bo'lishi kerak.")
            curr = P
            for step_k in range(2, scalar_k + 1):
                curr, desc = point_add(curr, P)
                steps.append(f"Qadam {step_k}P: {desc}")
                trace_points.append({"label": f"{step_k}P", "point": curr})
            result_point = curr

        ord_curr = P
        pt_order = 1
        while ord_curr is not None and pt_order <= group_order + 1:
            ord_curr, _ = point_add(ord_curr, P)
            pt_order += 1

        return {
            "p": p,
            "a": a,
            "b": b,
            "group_order": group_order,
            "point_order": pt_order,
            "all_points": all_points,
            "result_point": result_point if result_point is not None else "O (Cheksizlik nuqtasi)",
            "trace_points": trace_points,
            "steps": steps
        }

    # --- ECDH KEY EXCHANGE ---
    def ecdh_key_exchange(
        self,
        a: int,
        b: int,
        gx: int,
        gy: int,
        priv_alice: int,
        priv_bob: int
    ) -> dict:
        if self.n != 1:
            raise GaloisMathError("ECDH moduli tub maydon GF(p) uchun mo'ljallangan (n=1 bo'lishi kerak).")
        if self.p <= 3:
            raise GaloisMathError("Tub son p > 3 bo'lishi kerak.")

        p = self.p
        a %= p
        b %= p

        discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
        if discriminant == 0:
            raise GaloisMathError(f"Singulyar egri chiziq! 4a^3 + 27b^2 ≡ 0 (mod {p}).")

        G = [gx % p, gy % p]
        if (G[1] * G[1]) % p != (pow(G[0], 3, p) + a * G[0] + b) % p:
            raise GaloisMathError(f"Generator nuqta G({G[0]}, {G[1]}) egri chiziqda yotmaydi!")

        if priv_alice < 2 or priv_bob < 2:
            raise GaloisMathError("Maxfiy kalitlar (d_A va d_B) kamida 2 ga teng butun son bo'lishi kerak.")

        def point_add(P, Q):
            if P is None:
                return Q
            if Q is None:
                return P
            x1, y1 = P
            x2, y2 = Q
            if x1 == x2 and (y1 + y2) % p == 0:
                return None
            if x1 == x2 and y1 == y2:
                lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
            else:
                lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
            x3 = (lam * lam - x1 - x2) % p
            y3 = (lam * (x1 - x3) - y1) % p
            return [x3, y3]

        def scalar_mul(k: int, P):
            res = None
            addend = P
            while k > 0:
                if k & 1:
                    res = point_add(res, addend)
                addend = point_add(addend, addend)
                k >>= 1
            return res

        ord_curr = G
        g_order = 1
        while ord_curr is not None and g_order <= p + 2 * int(p**0.5) + 5:
            ord_curr = point_add(ord_curr, G)
            g_order += 1

        pub_alice = scalar_mul(priv_alice, G)
        pub_bob = scalar_mul(priv_bob, G)

        if pub_alice is None or pub_bob is None:
            raise GaloisMathError("Maxfiy kalit G nuqtasi tartibiga karrali bo'lib qoldi (natija O cheksizlik nuqtasi). Boshqa d_A yoki d_B tanlang.")

        secret_alice = scalar_mul(priv_alice, pub_bob)
        secret_bob = scalar_mul(priv_bob, pub_alice)

        matched = (secret_alice == secret_bob) and (secret_alice is not None)

        shared_x = secret_alice[0] if secret_alice else 0
        derived_aes_key = hashlib.sha256(str(shared_x).encode("utf-8")).hexdigest()[:32].upper()
        formatted_aes_key = " ".join(derived_aes_key[i:i+2] for i in range(0, 32, 2))

        return {
            "curve": f"y² ≡ x³ + {a}x + {b} (mod {p})",
            "p": p,
            "generator": G,
            "generator_order": g_order,
            "alice": {
                "private_d": priv_alice,
                "public_Q": pub_alice,
                "computed_secret": secret_alice
            },
            "bob": {
                "private_d": priv_bob,
                "public_Q": pub_bob,
                "computed_secret": secret_bob
            },
            "matched": matched,
            "shared_x": shared_x,
            "derived_aes_key_hex": formatted_aes_key
        }
