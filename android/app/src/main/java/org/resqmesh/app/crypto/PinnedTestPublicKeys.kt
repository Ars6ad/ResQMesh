package org.resqmesh.app.crypto

/**
 * PUBLIC KEYS ONLY (safe to ship in the APK).
 * These match the synthetic TEST-ONLY public keys generated in protocol/vectors/phase3_vectors.json.
 * Production deployments replace these with real offline root + district keys.
 * NO private keys exist in main or release source sets.
 */
object PinnedTestPublicKeys {
    const val LIVE_ROOT_ED25519_PUB_HEX =
        "6834e3f45e1cc68b4475b74e8be3a7f5d5e1036ad6fc50b290b5db6c1a2e2071"
    const val LIVE_DISTRICT_ENC_X25519_PUB_HEX =
        "e45e66270e5f233f4d8b35e7f89614a441f964e24457b3b75f9c60072a6cf05d"
    const val LIVE_DISTRICT_SIGN_ED25519_PUB_HEX =
        "08949e46f595460506cf40f8c0848a04d5a53370f6f51b71b1db38422b61b2f3"

    const val PRACTICE_ROOT_ED25519_PUB_HEX =
        "6834e3f45e1cc68b4475b74e8be3a7f5d5e1036ad6fc50b290b5db6c1a2e2071"
    const val PRACTICE_DISTRICT_ENC_X25519_PUB_HEX =
        "e45e66270e5f233f4d8b35e7f89614a441f964e24457b3b75f9c60072a6cf05d"
    const val PRACTICE_DISTRICT_SIGN_ED25519_PUB_HEX =
        "c7f197654d3ef7b9a69054fc431cf2b7f6e6220581b3982124e2d53a1d32c84d"
}
