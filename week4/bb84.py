"""Classical SIMULATION of BB84. It does not protect the chat."""
import secrets

THRESHOLD = 0.11


def run_bb84(n=2048, eavesdrop=False):
    bit = lambda: secrets.randbits(1)
    sifted = errors = 0
    for _ in range(n):
        a_bit, a_basis = bit(), bit()
        value, basis = a_bit, a_basis
        if eavesdrop:  # intercept and resend
            e_basis = bit()
            if e_basis != basis:
                value = bit()
            basis = e_basis
        b_basis = bit()
        b_bit = value if b_basis == basis else bit()
        if b_basis == a_basis:
            sifted += 1
            errors += b_bit != a_bit
    qber = errors / sifted if sifted else 1.0
    verdict = "eavesdropper suspected, discard key" if qber > THRESHOLD else "no eavesdropper detected"
    return {"qber": qber, "sifted": sifted, "verdict": verdict}
