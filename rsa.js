/* =========================================================
   rsa.js: RSA algorithm written from scratch (no crypto libraries)

   Uses JavaScript BigInt so the math never loses precision.
   ========================================================= */

const RSA = (() => {

  // ---- Check if a number is prime (trial division, fine for small demo primes)
  function isPrime(num) {
    const n = BigInt(num);
    if (n < 2n) return false;
    if (n % 2n === 0n) return n === 2n;
    for (let i = 3n; i * i <= n; i += 2n) {
      if (n % i === 0n) return false;
    }
    return true;
  }

  // ---- Greatest common divisor (Euclid's algorithm)
  function gcd(a, b) {
    a = BigInt(a); b = BigInt(b);
    while (b !== 0n) {
      [a, b] = [b, a % b];
    }
    return a;
  }

  // ---- Modular inverse: find d so that (e * d) % phi === 1
  //      Uses the Extended Euclidean Algorithm.
  function modInverse(e, phi) {
    e = BigInt(e); phi = BigInt(phi);
    let [oldR, r] = [e, phi];
    let [oldS, s] = [1n, 0n];
    while (r !== 0n) {
      const q = oldR / r;
      [oldR, r] = [r, oldR - q * r];
      [oldS, s] = [s, oldS - q * s];
    }
    if (oldR !== 1n) return null;          // no inverse exists
    return ((oldS % phi) + phi) % phi;     // make it positive
  }

  // ---- Fast modular exponentiation: (base ^ exp) % mod
  //      "Square and multiply" so we never build a giant number.
  function modPow(base, exp, mod) {
    base = BigInt(base) % BigInt(mod);
    exp = BigInt(exp); mod = BigInt(mod);
    let result = 1n;
    while (exp > 0n) {
      if (exp & 1n) result = (result * base) % mod;
      base = (base * base) % mod;
      exp >>= 1n;
    }
    return result;
  }

  // ---- Pick a random prime between min and max
  function randomPrime(min, max) {
    while (true) {
      const candidate = Math.floor(Math.random() * (max - min + 1)) + min;
      if (isPrime(candidate)) return candidate;
    }
  }

  // ---- STEP 1: Key generation
  function generateKeys(p, q, e) {
    p = BigInt(p); q = BigInt(q); e = BigInt(e);

    if (!isPrime(p)) throw new Error(`p = ${p} is not prime.`);
    if (!isPrime(q)) throw new Error(`q = ${q} is not prime.`);
    if (p === q)     throw new Error("p and q must be different primes.");

    const n = p * q;                       // modulus
    const phi = (p - 1n) * (q - 1n);       // Euler's totient

    if (e <= 1n || e >= phi) throw new Error(`e must be between 1 and φ = ${phi}.`);
    if (gcd(e, phi) !== 1n) throw new Error(`e = ${e} shares a factor with φ = ${phi}. Try another e (e.g. 3, 5, 7, 17, 65537).`);

    const d = modInverse(e, phi);          // private exponent

    return { p, q, n, phi, e, d };
  }

  // ---- STEP 2: Encryption  c = m^e mod n  (one character at a time)
  function encrypt(message, e, n) {
    const out = [];
    for (const ch of message) {
      const m = BigInt(ch.codePointAt(0));
      if (m >= BigInt(n)) throw new Error(`Character "${ch}" (code ${m}) is bigger than n = ${n}. Use bigger primes.`);
      out.push(modPow(m, e, n));
    }
    return out;
  }

  // ---- STEP 3: Decryption  m = c^d mod n
  function decrypt(cipherNumbers, d, n) {
    return cipherNumbers
      .map(c => String.fromCodePoint(Number(modPow(c, d, n))))
      .join("");
  }

  return { isPrime, gcd, modInverse, modPow, randomPrime, generateKeys, encrypt, decrypt };
})();

// Allow testing with Node.js (ignored in the browser)
if (typeof module !== "undefined") module.exports = RSA;
