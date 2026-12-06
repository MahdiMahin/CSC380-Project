/* =========================================================
   app.js: connects the web page to the RSA functions in rsa.js
   ========================================================= */

const $ = (id) => document.getElementById(id);
let keys = null;

function showMsg(text, type = "error") {
  const el = $("keyMsg");
  el.textContent = text;
  el.className = `msg ${text ? type : ""}`;
}

// ---- Step 1: generate keys from p, q, e
function generate() {
  try {
    keys = RSA.generateKeys($("pIn").value, $("qIn").value, $("eIn").value);
    $("nOut").textContent = keys.n;
    $("phiOut").textContent = keys.phi;
    $("eOut").textContent = keys.e;
    $("dOut").textContent = keys.d;
    $("pubOut").textContent = `(${keys.e}, ${keys.n})`;
    $("privOut").textContent = `(${keys.d}, ${keys.n})`;
    showMsg(`Keys generated. Check: e × d mod φ = ${(keys.e * keys.d) % keys.phi}`, "ok");
  } catch (err) {
    keys = null;
    ["nOut", "phiOut", "eOut", "dOut", "pubOut", "privOut"].forEach(id => $(id).textContent = "–");
    showMsg(err.message, "error");
  }
  // old ciphertext no longer matches the new keys
  $("cipherIn").value = "";
  $("plainOut").textContent = "";
  $("chips").innerHTML = '<p class="empty">Encrypted numbers appear here.</p>';
  $("encTrace").innerHTML = "";
  $("decTrace").innerHTML = "";
}

// ---- pick two random primes and a valid e
function randomize() {
  const p = RSA.randomPrime(101, 997);
  let q;
  do { q = RSA.randomPrime(101, 997); } while (q === p);
  const phi = BigInt((p - 1) * (q - 1));
  const e = [65537, 17, 7, 5, 3, 11, 13, 19, 23].find(x => BigInt(x) < phi && RSA.gcd(x, phi) === 1n);
  $("pIn").value = p;
  $("qIn").value = q;
  $("eIn").value = e;
  generate();
}

// ---- Step 2: encrypt with the public key (e, n)
function encrypt() {
  if (!keys) return showMsg("Generate keys first.");
  try {
    const msg = $("msgIn").value;
    if (!msg) return;
    const cipher = RSA.encrypt(msg, keys.e, keys.n);
    // one tile per character: the character on top, its encrypted number below
    $("chips").innerHTML = [...msg].map((ch, i) =>
      `<div class="chip" style="animation-delay:${Math.min(i, 30) * 25}ms"><small>${ch === " " ? "space" : escapeHtml(ch)}</small><b>${cipher[i]}</b></div>`
    ).join("");
    $("cipherIn").value = cipher.join(" ");
    $("plainOut").textContent = "";
    $("decTrace").innerHTML = "";
    const first = [...msg][0];
    const m = first.codePointAt(0);
    $("encTrace").innerHTML =
      `First character: "<b>${escapeHtml(first)}</b>" → m = ${m}<br>` +
      `c = ${m}<sup>${keys.e}</sup> mod ${keys.n} = <b>${cipher[0]}</b>`;
  } catch (err) {
    showMsg(err.message);
  }
}

// ---- Step 3: decrypt with the private key (d, n)
function decrypt() {
  if (!keys) return showMsg("Generate keys first.");
  const raw = $("cipherIn").value.trim();
  if (!raw) return;
  try {
    const nums = raw.split(/[\s,]+/).map(x => BigInt(x));
    $("plainOut").textContent = RSA.decrypt(nums, keys.d, keys.n);
    const m = RSA.modPow(nums[0], keys.d, keys.n);
    $("decTrace").innerHTML =
      `First number: c = ${nums[0]}<br>` +
      `m = ${nums[0]}<sup>${keys.d}</sup> mod ${keys.n} = <b>${m}</b> → "<b>${escapeHtml(String.fromCodePoint(Number(m)))}</b>"`;
  } catch (err) {
    $("plainOut").textContent = "";
    $("decTrace").innerHTML = `<span class="err">Could not decrypt. Ciphertext must be whole numbers separated by spaces.</span>`;
  }
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

$("genBtn").onclick = generate;
$("randomBtn").onclick = randomize;
$("encBtn").onclick = encrypt;
$("decBtn").onclick = decrypt;

generate(); // start with p = 61, q = 53, e = 17
