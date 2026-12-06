# CSC380-Project: RSA Asymmetric Encryption

CSC 380 Computer Security project: designing an asymmetric encryption and decryption algorithm using **RSA**.

**Live site:** https://csc380-project.vercel.app/

## Group Members
- Al Naheyan
- Mahdi Mahin
- Kapil Tamang

The RSA algorithm is implemented from scratch in JavaScript, with no crypto libraries. It uses `BigInt` so the math stays exact.

## How RSA Works

**Step 1: Key Generation**
1. Pick two different prime numbers `p` and `q`
2. Compute the modulus `n = p × q`
3. Compute Euler's totient `φ = (p − 1)(q − 1)`
4. Choose a public exponent `e` where `gcd(e, φ) = 1`
5. Find the private exponent `d` where `(e × d) mod φ = 1`

- Public key: `(e, n)` is shared with anyone
- Private key: `(d, n)` is kept secret

**Step 2: Encryption**: `c = m^e mod n`

**Step 3: Decryption**: `m = c^d mod n`

Text is encrypted one character at a time. Each character is turned into its character code `m` (for example, `"A"` = 65) and then encrypted.

### Worked example
| | Value |
|---|---|
| p, q | 17, 11 |
| n | 17 × 11 = 187 |
| φ | 16 × 10 = 160 |
| e | 7 |
| d | 23 (7 × 23 = 161 = 160 + 1) |
| Encrypt m = 88 | 88⁷ mod 187 = **11** |
| Decrypt c = 11 | 11²³ mod 187 = **88** |

## Code

| File | Purpose |
|---|---|
| `rsa.js` | The RSA algorithm |
| `demo.js` | Runs key generation, encryption and decryption in the terminal |
| `index.html` | Web page for the RSA tool |
| `style.css` | Web page styling |
| `app.js` | Connects the web page buttons to `rsa.js` |

Functions in `rsa.js`:

| Function | What it does |
|---|---|
| `isPrime(n)` | Checks that p and q are prime |
| `gcd(a, b)` | Euclid's algorithm, makes sure e and φ share no factors |
| `modInverse(e, φ)` | Extended Euclidean algorithm, finds the private key d |
| `modPow(b, e, n)` | Fast square-and-multiply for bᵉ mod n |
| `randomPrime(min, max)` | Picks a random prime in a range |
| `generateKeys(p, q, e)` | Builds n, φ, e and d, and checks the inputs are valid |
| `encrypt(text, e, n)` | Each character → m → c = mᵉ mod n |
| `decrypt(nums, d, n)` | Each c → m = cᵈ mod n → character |

## Running it

**Website:** open `index.html` in any browser. No install needed.

**Terminal:** requires [Node.js](https://nodejs.org/).

```bash
node demo.js                              # default message, p = 61, q = 53, e = 17
node demo.js "Hello CCNY!"                # your own message
node demo.js "Hello CCNY!" 17 11 7        # your own p, q, e
node demo.js "Hello CCNY!" random         # random primes
```

Example output:
```
=== STEP 1: KEY GENERATION ===
p = 61, q = 53
n = p * q = 3233
phi = (p-1)(q-1) = 3120
e = 17   (gcd(e, phi) = 1)
d = 2753   (e * d mod phi = 1)
Public key  (e, n) = (17, 3233)
Private key (d, n) = (2753, 3233)

=== STEP 2: ENCRYPTION  c = m^e mod n ===
Message: "Hi"
  'H' -> m = 72 -> c = 3000
  'i' -> m = 105 -> c = 3179
Ciphertext: 3000 3179

=== STEP 3: DECRYPTION  m = c^d mod n ===
Decrypted: "Hi"
Match: decrypted text equals the original
```

## Security Note
This project uses small primes so the numbers are easy to follow. Real RSA uses keys of 2048 bits or more, plus padding (such as OAEP). Without those, RSA is not secure. This project is for learning only.
