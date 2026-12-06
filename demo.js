/* =========================================================
   demo.js: run RSA from the terminal

   Usage:
     node demo.js                          (default message and keys)
     node demo.js "your message"           (default keys p=61, q=53, e=17)
     node demo.js "your message" p q e     (your own keys)
     node demo.js "your message" random    (random primes)
   ========================================================= */

const RSA = require("./rsa.js");

const args = process.argv.slice(2);
const message = args[0] || "Hello CCNY!";
let p, q, e;

if (args[1] === "random") {
  p = RSA.randomPrime(101, 997);
  do { q = RSA.randomPrime(101, 997); } while (q === p);
  const phi = BigInt((p - 1) * (q - 1));
  e = [65537, 17, 7, 5, 3, 11, 13, 19, 23].find(x => BigInt(x) < phi && RSA.gcd(x, phi) === 1n);
} else {
  p = args[1] || 61;
  q = args[2] || 53;
  e = args[3] || 17;
}

try {
  // ---- Step 1: Key generation
  const k = RSA.generateKeys(p, q, e);
  console.log("\n=== STEP 1: KEY GENERATION ===");
  console.log(`p = ${k.p}, q = ${k.q}`);
  console.log(`n = p * q = ${k.n}`);
  console.log(`phi = (p-1)(q-1) = ${k.phi}`);
  console.log(`e = ${k.e}   (gcd(e, phi) = ${RSA.gcd(k.e, k.phi)})`);
  console.log(`d = ${k.d}   (e * d mod phi = ${(k.e * k.d) % k.phi})`);
  console.log(`Public key  (e, n) = (${k.e}, ${k.n})`);
  console.log(`Private key (d, n) = (${k.d}, ${k.n})`);

  // ---- Step 2: Encryption
  const cipher = RSA.encrypt(message, k.e, k.n);
  console.log("\n=== STEP 2: ENCRYPTION  c = m^e mod n ===");
  console.log(`Message: "${message}"`);
  [...message].forEach((ch, i) => {
    console.log(`  '${ch}' -> m = ${ch.codePointAt(0)} -> c = ${cipher[i]}`);
  });
  console.log(`Ciphertext: ${cipher.join(" ")}`);

  // ---- Step 3: Decryption
  const plain = RSA.decrypt(cipher, k.d, k.n);
  console.log("\n=== STEP 3: DECRYPTION  m = c^d mod n ===");
  console.log(`Decrypted: "${plain}"`);
  console.log(plain === message ? "Match: decrypted text equals the original\n" : "ERROR: mismatch\n");
} catch (err) {
  console.error("Error:", err.message);
  process.exit(1);
}
