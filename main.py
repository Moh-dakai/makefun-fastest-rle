import os


class _RunMap(dict):
    def __missing__(self, key: bytes) -> str:
        return f"{chr(key[0] - 0x40)}{len(key)}"


def _build_run_map() -> _RunMap:
    return _RunMap(
        {
            bytes([c + 0x40]) + bytes([c]) * (k - 1): f"{chr(c)}{k}"
            for c in range(97, 123)
            for k in range(1, 20)
        }
    )


def _encode_sparse(b: bytes, nz: int, n: int) -> bytes:
    """Fast path when most runs have length 1 (few continuation zero bytes)."""
    z = nz.to_bytes(n, "big")
    s = b.decode("ascii")
    t = "1".join(s) + "1"
    out: list[str] = []
    append = out.append
    last = 0
    pos = z.find(b"\x00")
    while pos != -1:
        start = pos - 1
        end = pos + 1
        while end < n and z[end] == 0:
            end += 1
        if start > last:
            append(t[last * 2 : start * 2])
        append(f"{s[start]}{end - start}")
        last = end
        pos = z.find(b"\x00", end)
    if last < n:
        append(t[last * 2 :])
    return "".join(out).encode("ascii")


def encode_rle(data: bytes) -> bytes:
    """Encode one line of lowercase ASCII letters into run-length bytes."""
    b = data.rstrip(b"\r\n")
    n = len(b)
    if n == 0:
        return b""
    if n == 1:
        return b + b"1"
    if b[0] == b[1] and b[:64] == b[:1] * 64 and b == b[:1] * n:
        return f"{chr(b[0])}{n}".encode("ascii")

    x = int.from_bytes(b, "big")
    h80 = int.from_bytes(b"\x80" * n, "big")
    h7f = h80 - (h80 >> 7)
    nz = ((x ^ (x >> 8)) + h7f) & h80
    u = (nz | x).to_bytes(n, "big").decode("latin1").encode("utf-8")
    zc = 2 * n - len(u)

    if zc == 0:
        return ("1".join(b.decode("ascii")) + "1").encode("ascii")

    if zc * 8 < n:
        return _encode_sparse(b, nz, n)

    run_map = _build_run_map()
    it = iter(u.split(b"\xc3"))
    next(it)
    return "".join(map(run_map.__getitem__, it)).encode("ascii")


def main() -> None:
    """Read the single .in file from input dir and write .out to output dir."""
    os.umask(0o022)
    in_dir = os.environ.get("MAKEFUN_INPUT_DIR", "/input")
    out_dir = os.environ.get("MAKEFUN_OUTPUT_DIR", "/output")
    os.makedirs(out_dir, exist_ok=True)
    for name in os.listdir(in_dir):
        if name.endswith(".in"):
            in_path = os.path.join(in_dir, name)
            out_path = os.path.join(out_dir, name[:-3] + ".out")
            with open(in_path, "rb") as fin:
                data = fin.read()
            result = encode_rle(data)
            with open(out_path, "wb") as fout:
                fout.write(result)
            break


if __name__ == "__main__":
    main()
