# Release keystore

Put the keystore here as `cairn-release.jks`. The release build reads it with:

- alias: `cairn`
- store and key password: the `KSP` GitHub Actions secret (KeyStorePassword)

Generate one (use the same password as the KSP secret):

    keytool -genkeypair -v -keystore cairn-release.jks -alias cairn \
      -keyalg RSA -keysize 2048 -validity 10000

Keep a backup of the keystore and the password. If either is lost, updates cannot be installed over
existing copies of the app.
