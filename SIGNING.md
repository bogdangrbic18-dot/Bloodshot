# Code signing (getting rid of "Windows protected your PC")

Windows SmartScreen warns about any `.exe` that isn't signed by a verified publisher. Code
signing proves who made the file. It **can't be done for you by anyone else**: the certificate
is tied to your verified identity, and it costs money.

Until it's signed, people can still install Bloodshot: **More info → Run anyway**.

## Options (cheapest first)

| Option | Cost | Notes |
|---|---|---|
| **Azure Trusted Signing** (Microsoft) | about $10 / month | Cheapest real option. Identity check (a few days). Available to individuals in the US/Canada and to organisations in more countries; check the current eligibility on Microsoft's page. |
| **OV code-signing certificate** (Certum, Sectigo, SSL.com…) | about $100–300 / year | Certum's "Open Source Code Signing" is cheap for open-source projects. The certificate now comes on a USB key or as a cloud key. |
| **EV certificate** | about $300–600 / year | Same as OV, plus a faster SmartScreen reputation. Mostly for companies. |

Even signed apps can show a warning for the first weeks, until enough people have downloaded
them ("reputation").

## Signing with Azure Trusted Signing

1. Create an Azure account and a **Trusted Signing account**, then complete **identity validation**.
2. Create a **certificate profile** (Public Trust).
3. Install the signing tools:
   ```
   winget install -e --id Microsoft.Azure.TrustedSigningClientTools
   ```
4. Make `metadata.json`:
   ```json
   { "Endpoint": "https://<region>.codesigning.azure.net", "CodeSigningAccountName": "<account>",
     "CertificateProfileName": "<profile>" }
   ```
5. Sign the app, then the installer:
   ```
   signtool sign /v /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 ^
     /dlib "%LOCALAPPDATA%\Microsoft\MicrosoftTrustedSigningClientTools\Azure.CodeSigning.Dlib.dll" ^
     /dmdf metadata.json "dist\Bloodshot Capture\Bloodshot Capture.exe"
   ```

## Let the installer sign everything automatically

In the Inno Setup IDE: **Tools → Configure Sign Tools → Add**. Name it `bloodshot` and use the
command above with `$f` in place of the file name. Then remove the `;` in front of these two lines
in `installer\BloodshotSetup.iss`:

```
SignTool=bloodshot
SignedUninstaller=yes
```

Sign `dist\Bloodshot Capture\Bloodshot Capture.exe` first (step 5), then run `build_installer.bat`.
