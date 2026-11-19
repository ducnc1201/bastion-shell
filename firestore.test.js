const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_ops_123";
const BOB_UID = "bob_sec_456";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

function pastDate(msOffset = 2000) {
  return new Date(Date.now() - msOffset);
}

// --- 1. UNAUTHENTICATED ACCESS DENIAL ---

test("Unauthenticated user cannot read or write any vault, profile, key, or knownHost", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection(`users/${ALICE_UID}/vault`).get());
  await assertFails(unauthDb.collection(`users/${ALICE_UID}/profiles`).get());
  await assertFails(unauthDb.collection(`users/${ALICE_UID}/keys`).get());
  await assertFails(unauthDb.collection(`users/${ALICE_UID}/knownHosts`).get());
  await assertFails(
    unauthDb.doc(`users/${ALICE_UID}/vault/config`).set({
      userId: ALICE_UID,
      saltBase64: "c2FsdA==",
      iterations: 310000,
      verifierCiphertext: "Y2lwaGVy",
      verifierIv: "aXZiYXNlNjQ=",
      schemaVersion: 1,
      createdAt: pastDate(),
      updatedAt: pastDate(),
    })
  );
});

// --- 2. VAULT CONFIG RULES ---

test("Owner can create, read, and rotate vault config; non-owner and ghost fields rejected", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const ts = pastDate(5000);

  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/vault/config`).set({
      userId: ALICE_UID,
      saltBase64: "cmFuZG9tU2FsdDE2Qnl0ZXM=",
      iterations: 310000,
      verifierCiphertext: "ZW5jcnlwdGVkVmVyaWZpZXI=",
      verifierIv: "MTJieXRlaXYxMjM0",
      schemaVersion: 1,
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Owner read succeeds
  await assertSucceeds(aliceDb.doc(`users/${ALICE_UID}/vault/config`).get());

  // Cross-user read & write rejected
  await assertFails(bobDb.doc(`users/${ALICE_UID}/vault/config`).get());
  await assertFails(
    bobDb.doc(`users/${ALICE_UID}/vault/config`).update({
      saltBase64: "aGlqYWNrZWQ=",
      updatedAt: pastDate(1000),
    })
  );

  // Rotate master passphrase (partial update preserving createdAt & userId)
  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/vault/config`).update({
      saltBase64: "bmV3U2FsdDE2Qnl0ZXM=",
      verifierCiphertext: "bmV3VmVyaWZpZXI=",
      verifierIv: "bmV3SXYxMjM0NTY=",
      updatedAt: pastDate(1000),
    })
  );

  // Reject wrong docId or ghost field
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/vault/other`).set({
      userId: ALICE_UID,
      saltBase64: "c2FsdA==",
      iterations: 310000,
      verifierCiphertext: "Y2lwaGVy",
      verifierIv: "aXZiYXNlNjQ=",
      schemaVersion: 1,
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/vault/config`).update({
      isAdmin: true,
      updatedAt: pastDate(500),
    })
  );
});

// --- 3. SESSION PROFILES RULES ---

test("Owner can CRUD session profiles; invalid protocol, extra id field, future timestamp, and cross-user access rejected", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const ts = pastDate(5000);

  // Empty subcollection list succeeds for owner
  await assertSucceeds(aliceDb.collection(`users/${ALICE_UID}/profiles`).get());

  // Create valid SSH profile (mirrors Kotlin Repository payload — no `id` field)
  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).set({
      userId: ALICE_UID,
      name: "Prod Bastion EU",
      groupName: "Production",
      protocol: "SSH",
      host: "bastion.eu.internal",
      port: 22,
      username: "ops",
      authType: "FIDO2_SK",
      linkedKeyId: "key_yubikey_01",
      pinned: true,
      encryptedSecrets: "ZW5jcnlwdGVk",
      secretsIv: "aXYxMjM0NTY=",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Partial pin toggle update succeeds
  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).update({
      pinned: false,
      updatedAt: pastDate(1000),
    })
  );

  // Last connected timestamp update succeeds
  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).update({
      lastConnectedAt: pastDate(500),
      updatedAt: pastDate(500),
    })
  );

  // Reject mutating immutable createdAt
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).update({
      createdAt: pastDate(100),
      updatedAt: pastDate(100),
    })
  );

  // Reject `@DocumentId` field `id` in payload
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_bad_id`).set({
      id: "prof_bad_id",
      userId: ALICE_UID,
      name: "Bad",
      groupName: "",
      protocol: "SSH",
      host: "10.0.0.1",
      port: 22,
      username: "root",
      authType: "PASSWORD",
      linkedKeyId: "",
      pinned: false,
      encryptedSecrets: "",
      secretsIv: "",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Reject invalid protocol & future timestamp
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_bad_proto`).set({
      userId: ALICE_UID,
      name: "Telnet",
      groupName: "",
      protocol: "TELNET",
      host: "10.0.0.1",
      port: 23,
      username: "root",
      authType: "PASSWORD",
      linkedKeyId: "",
      pinned: false,
      encryptedSecrets: "",
      secretsIv: "",
      createdAt: ts,
      updatedAt: ts,
    })
  );
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/profiles/prof_future`).set({
      userId: ALICE_UID,
      name: "Future",
      groupName: "",
      protocol: "VNC",
      host: "10.0.0.2",
      port: 5900,
      username: "",
      authType: "PASSWORD",
      linkedKeyId: "",
      pinned: false,
      encryptedSecrets: "",
      secretsIv: "",
      createdAt: new Date(Date.now() + 60000),
      updatedAt: new Date(Date.now() + 60000),
    })
  );

  // Cross-user isolation
  await assertFails(bobDb.collection(`users/${ALICE_UID}/profiles`).get());
  await assertFails(bobDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).get());
  await assertFails(bobDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).delete());

  // Owner delete succeeds
  await assertSucceeds(aliceDb.doc(`users/${ALICE_UID}/profiles/prof_prod_01`).delete());
});

// --- 4. STORED KEYS RULES ---

test("Owner can manage encrypted keys, biometric keys, and FIDO2 SK keys; immutable public key cannot be tampered", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const ts = pastDate(5000);

  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/keys/key_fido_01`).set({
      userId: ALICE_UID,
      label: "YubiKey 5C NFC",
      keyType: "FIDO2_ED25519_SK",
      publicKeyOpenSsh: "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t ssh:",
      fingerprintSha256: "SHA256:abcdef1234567890",
      deviceOnly: false,
      deviceLabel: "YubiKey 5C NFC",
      rpId: "ssh:",
      encryptedKeyMaterial: "ZW5jcnlwdGVkSGFuZGxl",
      materialIv: "aXZiYXNlNjQ=",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  // Rename and re-encrypt during passphrase rotation succeeds
  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/keys/key_fido_01`).update({
      label: "Primary YubiKey",
      deviceLabel: "YubiKey 5C",
      encryptedKeyMaterial: "cmVlbmNyeXB0ZWQ=",
      materialIv: "bmV3aXYxMjM=",
      updatedAt: pastDate(1000),
    })
  );

  // Cannot mutate publicKeyOpenSsh or keyType after creation
  await assertFails(
    aliceDb.doc(`users/${ALICE_UID}/keys/key_fido_01`).update({
      publicKeyOpenSsh: "ssh-ed25519 tampered",
      updatedAt: pastDate(500),
    })
  );

  // Cross-user rejected
  await assertFails(bobDb.doc(`users/${ALICE_UID}/keys/key_fido_01`).get());
  await assertSucceeds(aliceDb.doc(`users/${ALICE_UID}/keys/key_fido_01`).delete());
});

// --- 5. KNOWN HOSTS RULES ---

test("Owner can save and update TOFU known hosts; cross-user denied", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const ts = pastDate(5000);

  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/knownHosts/host_abc123`).set({
      userId: ALICE_UID,
      hostPort: "192.168.1.50:22",
      algorithm: "ssh-ed25519",
      fingerprintSha256: "SHA256:xyz987654321",
      publicKeyBase64: "AAAAC3NzaC1lZDI1NTE5AAAA",
      createdAt: ts,
      updatedAt: ts,
    })
  );

  await assertSucceeds(
    aliceDb.doc(`users/${ALICE_UID}/knownHosts/host_abc123`).update({
      algorithm: "ssh-ed25519",
      fingerprintSha256: "SHA256:rotated123456",
      publicKeyBase64: "AAAAC3NzaC1lZDI1NTE5BBBB",
      updatedAt: pastDate(500),
    })
  );

  await assertFails(bobDb.doc(`users/${ALICE_UID}/knownHosts/host_abc123`).get());
  await assertSucceeds(aliceDb.doc(`users/${ALICE_UID}/knownHosts/host_abc123`).delete());
});
