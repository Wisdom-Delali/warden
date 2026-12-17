# Release signing key

`release-public-key.pem` (ECDSA P-256) is compiled into Warden. The app installs an update only if
the release manifest is signed by the matching private key, which lives **only** in the
`WARDEN_SIGNING_KEY` GitHub Actions secret and in your offline backup.

Generate it once, on your own machine (never in a shared or cloud environment):

```bash
dotnet run --project tools/Warden.ReleaseTool -- keygen
```

If the private key is ever leaked, generate a new pair, replace the secret, and ship a release
signed with the OLD key containing the NEW public key. Installed copies then rotate safely.
If the private key is LOST, installed copies cannot be auto-updated. Users must reinstall manually.
Back it up.
