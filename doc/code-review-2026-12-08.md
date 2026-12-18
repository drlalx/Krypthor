# Code-, Architektur- & Security-Review – Krypthor Vault

- **Datum:** 2026-12-08
- **Geprüfter Stand:** `HEAD = 74abb14` (`main`) + uncommittete `cargo-wix`-Erweiterungen
- **Teststatus:** 49/49 Tests bestanden (Linux & Windows `pcdrju`), `cargo clippy --all-targets`: 0 Fehler / 0 Warnungen

---

## 1. Git-Working-Tree & Release-Blocker

### B1 – Lokaler `winit`-Pfad in `Cargo.toml` / `Cargo.lock` (`BLOCKER` vor Push)
- **Stellen:** `Cargo.toml:75-78`, `Cargo.lock:964-968`
- **Befund:** In `[patch.crates-io]` steht uncommittet `winit = { path = "../vendor/winit" }` statt der Git-Revision aus `HEAD`.
- **Auswirkung:** Wird diese Änderung mitgepusht, brechen alle Matrix-Builds in `.github/workflows/release.yml` (Linux, macOS, Windows) sofort ab, da `../vendor/winit` im CI-Runner nicht existiert.
- **Empfehlung:** Vor einem Commit/Push den `[patch.crates-io]`-Eintrag in `Cargo.toml` und `Cargo.lock` auf der Git-Revision belassen (bzw. lokale Pfad-Overrides außerhalb des getrackten Manifests halten).

### Status `cargo-wix`-Integration (`OK`)
- **Dateien:** `wix/main.wxs`, `wix/License.rtf`, `resources/images/krypthor.ico`, `.gitattributes`, `.github/workflows/release.yml`, `README.md`
- **Befund:** Auf `pcdrju` mit WiX Toolset `3.14.1.8722` und `cargo-wix 0.3.9` fehler- und warnungsfrei gebaut (`krypthor-v0.1.0-x86_64-pc-windows-msvc.msi`, Entpack- und Starttest via `msiexec /a` erfolgreich).

---

## 2. Kritische Security-Findings (`CRITICAL`)

### C1 – AES-256-GCM Nonce-Reuse unter demselben `master_key` **[BEHOBEN am 2026-12-18]**
- **Stelle:** `src/vault.rs:189-205` (`encrypt_file_payload_with_compression`), Kommentar in `src/vault.rs:71`
- **Befund:** `relative_path` und `data_to_encrypt` werden in zwei separaten `cipher.encrypt(&nonce, ...)`-Aufrufen mit **demselben `master_key` und exakt derselben 12-Byte-Nonce** verschlüsselt.
- **Auswirkung:**
  1. **Vertraulichkeitsbruch (Two-Time-Pad):** Beide Ciphertexte nutzen denselben CTR-Keystream ($C_{\text{path}} \oplus C_{\text{content}} = P_{\text{path}} \oplus P_{\text{content}}$). Da Zstd-komprimierte Daten immer mit den festen Magic-Bytes `0x28 B5 2F FD` beginnen (und Formate wie PDF/PNG/ZIP feste Header besitzen), lassen sich Pfadpräfixe bzw. Dateianfänge unmittelbar per XOR ableiten.
  2. **Integritätsbruch (Joux's Forbidden Attack):** Aus zwei GCM-Tags unter identischer `(Key, Nonce)` kann der GHASH-Authentifizierungsschlüssel $H = \text{AES}_{\text{master\_key}}(0)$ algebraisch berechnet werden. Da $H$ nur vom `master_key` abhängt, ist die Authentizität für den **gesamten Vault** kompromittiert.
- **Empfehlung:** Neues Format `PAYLOAD_VERSION_2` einführen:
  - Entweder einen einzigen AEAD-Verschlüsselungsaufruf über `[path_len][path][content]` (bzw. Pfad/Header-Metadaten als AAD binden) oder zwei unabhängige zufällige 12-Byte-Nonces bzw. via HKDF getrennte Subkeys für Header und Content verwenden.
  - Lese-Kompatibilität für `v1` und `v0` beibehalten und ein CLI-/API-Migrationskommando (`krypthor migrate`) ergänzen.

### C2 – Unauthentifizierter Hintergrund-Webdaemon, `CorsLayer::permissive()` & Inline-Preview-XSS **[BEHOBEN am 2026-12-09]**
- **Stellen:** `src/web_server.rs` (`security_middleware`, `index_handler`, `preview_file_handler`, `recovery_key_handler`, `build_router`), `src/web/index.html`, `Cargo.toml`
- **Umgesetzter Fix:**
  - `CorsLayer::permissive()` sowie die nun ungenutzte `tower-http`-Abhängigkeit vollständig entfernt.
  - Zentrale `security_middleware` für alle Routen ergänzt: strikte `Host`-Validierung (DNS-Rebinding-Schutz gegen nicht-lokale Hosts), `Sec-Fetch-Site: cross-site`-Blockierung und strikte `Origin`-Prüfung inkl. Host/Port-Abgleich.
  - 256-Bit-Daemon-Auth-Token (`KRYPTHOR_API_TOKEN` oder zufällig pro Start) mit Constant-Time-Vergleich: `GET /` setzt `HttpOnly; SameSite=Strict`-Cookie (`krypthor_session`) + `<meta name="krypthor-token">` + Security-Header (`X-Frame-Options: DENY`, `CSP`, `nosniff`); mutierende `/api/*`-Requests verlangen zwingend `X-Krypthor-Token` oder `Authorization: Bearer` (CSRF-Schutz), sichere `GET`/`HEAD`-Requests akzeptieren zusätzlich das `SameSite=Strict`-Cookie (für Downloads/Previews im Dashboard).
  - `preview_file_handler` erzwingt `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` und liefert aktive Web-Inhalte (`.html`, `.htm`, `.xhtml`, `.js`, `.xml`) als `text/plain; charset=utf-8` aus.
  - `/api/vaults/recovery_key` (inkl. Web-UI-Modal) verlangt jetzt zwingend eine erneute Passwort- (+ ggf. Keyfile-)Verifikation über `vault::unlock_vault`.
  - Abgesichert durch 3 neue Tests (`test_c2_no_permissive_cors_and_origin_host_protection`, `test_c2_api_token_and_session_cookie_authentication`, `test_c2_preview_csp_sandbox_and_recovery_key_reauth`).

---

## 3. Hohe Security- & Datenintegritäts-Findings (`HIGH`)

### H1 – FUSE `get_decrypted_file_size` liest Legacy-v0-Header auf v1-Dateien
- **Stelle:** `src/fs_fuse.rs:261-273`
- **Befund:** `get_decrypted_file_size` liest nur 16 Bytes und interpretiert `header[12..16]` als `path_len`. Im aktuellen v1-Format (`KRYP` + Version + Compression + Reserved + 12 Bytes Nonce + 4 Bytes `path_len`) liegen an `12..16` jedoch zufällige Nonce-Bytes. Zudem wird bei Zstd-Komprimierung die unkomprimierte Größe nirgends im Header gespeichert.
- **Auswirkung:** `file_len < 32 + path_len` trifft fast immer zu, sodass FUSE `st_size = 0` für ungeöffnete v1-Dateien meldet. Werkzeuge, die sich beim Lesen auf `getattr().size` verlassen, lesen leere oder (bei Komprimierung) abgeschnittene Dateien.
- **Empfehlung:** Unkomprimierte Klartextgröße (8 Bytes `u64`) authentifiziert im Datei-Header (`PAYLOAD_VERSION_2`) speichern; für bestehende v1-Dateien in `get_decrypted_file_size` den v1-Magic-Header korrekt parsen und bei Zstd-Dateien die tatsächliche Größe beim Baumaufbau / Header-Lesen ermitteln.

### H2 – Path Traversal beim Export & fehlende Pfadbindung in `read_file` **[BEHOBEN am 2026-12-18]**
- **Stellen:** `src/vault.rs:1764-1769` (`export_vault`), `src/vault.rs:686-712` (`write_file_with_compression`), `src/vault.rs:762-780` (`read_file`)
- **Befund:**
  1. `export_vault` verknüpft `dest_dir.join(&target_rel_path)` ohne Prüfung auf `Component::ParentDir` (`..`), `RootDir` oder `Prefix`. Auch `write_file_with_compression` lehnt `../`, führende `/` oder Windows-Backslashes (`\`) nicht ab.
  2. `read_file` ignoriert den im Datei-Header entschlüsselten Pfad (`let (_, content) = decrypt_file_payload(...)?`) und gleicht ihn nicht mit dem angeforderten `relative_path` ab.
- **Auswirkung:**
  - Manipulierte oder fehlerhaft importierte Pfade mit `../` können beim Export beliebige Dateien außerhalb des Zielordners überschreiben (Arbitrary File Overwrite / Zip-Slip-Äquivalent).
  - Ein Angreifer mit Schreibzugriff auf den synchronisierten Ciphertext-Ordner `d/` kann zwei `.c9r`-Dateien vertauschen (Ciphertext-Swap), ohne dass `read_file` dies bemerkt.
- **Empfehlung:**
  - Zentrale Funktion `sanitize_vault_rel_path(path: &str) -> Result<String, String>` einführen (Backslashes normalisieren oder ablehnen, `..` / leere / absolute Pfade strikt abweisen) und bei allen Lese-, Schreib- und Exportpfaden erzwingen.
  - In `read_file` prüfen, dass `decrypted_rel_path == normalized_relative_path` gilt.

### H3 – Falsche Recovery-Keys werden als gültig akzeptiert **[BEHOBEN am 2026-12-18]**
- **Stellen:** `src/web_server.rs:1241-1273`, `src/main.rs:466-492`, `src/tui_app.rs:153-172`, `src/egui_ui.rs:1095-1120`
- **Befund:** Zur Validierung eines Recovery-Keys rufen alle Frontends `vault::list_files(vault_dir, &master_key)` auf. `list_files_with_details` (`src/vault.rs:1135-1143`) überspringt jedoch nicht entschlüsselbare `.c9r`-Dateien stillschweigend und gibt `Ok(Vec::new())` zurück.
- **Auswirkung:** **Jeder beliebige 64-Zeichen-Hex-String** wird als gültiger Recovery-Key akzeptiert und entsperrt den Vault (als vermeintlich leeren Vault). Werden anschließend Dateien angelegt/hochgeladen, werden sie mit dem falschen Master-Key in denselben Vault geschrieben.
- **Empfehlung:** Einen authentifizierten Key-Check-Wert (z. B. verschlüsselter Verifikationsblock in `masterkey.json` / `vault.json` oder zumindest strikte Prüfung gegen vorhandene `.c9r`-Dateien via `verify_vault_integrity` mit Fehler bei `corrupted_files > 0`) für `unlock_vault_with_recovery_key` einführen.

### H4 – FUSE `rename_recursive` löscht physische Datei vor dem Neuschreiben
- **Stelle:** `src/fs_fuse.rs:212-227`
- **Befund:** `vault::delete_file` wird *vor* `self.write_file_to_disk(inode)?` aufgerufen.
- **Auswirkung:** Schlägt das Schreiben fehl (z. B. Speicherplatz voll, I/O-Fehler, Prozessabbruch), ist die alte `.c9r`-Datei bereits auf der Festplatte gelöscht (Datenverlust).
- **Empfehlung:** Zuerst unter dem neuen Pfad auf Disk schreiben (`write_file_to_disk`) und erst nach erfolgreichem Abschluss die alte physische Datei löschen (analog zu `vault::rename_file` in `src/vault.rs:805-808`).

### H5 – Fehlende Speicherbereinigung (`zeroize`) für Schlüssel und Passwörter **[BEHOBEN am 2026-12-18]**
- **Stellen:** `src/vault.rs:22-54, 623-669`, `src/web_server.rs:19-23, 438-448`, `src/egui_ui.rs:82`, `src/tui_app.rs`
- **Befund:** `master_key: [u8; 32]`, `derived_key: [u8; 32]`, `keyfile_bytes: Vec<u8>` und Passwort-Strings werden beim Freigeben oder Sperren eines Vaults nicht im RAM überschrieben.
- **Auswirkung:** Sensibles Schlüsselmaterial verbleibt nach dem Locken im Prozessspeicher (Core-Dumps, Swap, Memory-Inspection).
- **Empfehlung:** Einen Wrapper-Typ `MasterKey(Zeroizing<[u8; 32]>)` (über die bereits im Lockfile vorhandene Crate `zeroize`) für alle Schlüssel und `Zeroizing<String>` / `Zeroizing<Vec<u8>>` für Passwörter und Keyfiles verwenden.

---

## 4. Mittlere & Niedrige Findings (`MEDIUM` / `LOW`)

### M1 – Vollständige Datei-Entschlüsselung im RAM bei jedem Listing / WebDAV-Zugriff
- **Stellen:** `src/vault.rs:1112-1150` (`list_files_with_details`), `src/vault.rs:1475-1506` (`get_vault_stats`), `src/webdav_fs.rs:242, 279, 354`
- **Befund:** Um Dateipfade und Dateigrößen aufzulisten, liest, entschlüsselt und dekomprimiert `list_files_with_details` den kompletten Inhalt **jeder** Datei im Vault. In `webdav_fs.rs` passiert dies synchron innerhalb von `async`-Handlern bei `open`, `read_dir` und `metadata`.
- **Auswirkung:** Hoher RAM-/CPU-Verbrauch und Blockieren der Tokio-Worker-Threads schon bei mittelgroßen Vaults.
- **Empfehlung:** Nur den verschlüsselten Header (Pfad + unkomprimierte Größe) entschlüsseln, ohne den Content-Block zu lesen; blockierende Dateioperationen in `web_server.rs` / `webdav_fs.rs` über `tokio::task::spawn_blocking` kapseln.

### M2 – 2-MiB-Upload-Limit im Web-Server & unbegrenzte Zstd-Dekomprimierung
- **Stellen:** `src/web_server.rs:1476` (`/api/vaults/upload`), `src/vault.rs:271` (`zstd::decode_all`)
- **Befund:**
  - Axum begrenzt `Multipart`-Requests standardmäßig auf 2 MiB (`DefaultBodyLimit`), sodass größere Datei-Uploads über das Web-Dashboard fehlschlagen.
  - `zstd::decode_all` dekomprimiert ohne Obergrenze in den Speicher.
- **Empfehlung:** Für `/api/vaults/upload` ein explizites, sinnvolles `DefaultBodyLimit::max(...)` (bzw. Streaming-Upload) konfigurieren und beim Zstd-Decoding ein Größenlimit (z. B. via `Read::take`) setzen.

### L1 – `vaults.json` liegt relativ im aktuellen Arbeitsverzeichnis (`CWD`)
- **Stelle:** `src/lib.rs:18`
- **Befund:** `CONFIG_FILE = "vaults.json"` wird relativ zum jeweiligen Startverzeichnis aufgelöst.
- **Auswirkung:** Je nachdem, aus welchem Ordner `krypthor` (CLI, GUI, TUI, MSI-Shortcut in `Program Files\Krypthor Vault\bin` ohne Schreibrechte!) gestartet wird, wird eine andere `vaults.json` gelesen oder das Speichern schlägt stillschweigend fehl (`let _ = fs::write(...)` in `src/lib.rs:39`!).
- **Besonders wichtig für den neuen MSI-Installer:** Die Startmenü-Verknüpfung in `wix/main.wxs` hat `WorkingDirectory='Bin'` (`C:\Program Files\Krypthor Vault\bin\`). Normale Windows-Benutzer haben unter `C:\Program Files\...` **keine Schreibrechte** — `save_saved_vaults` schlägt dort also ohne Fehlermeldung fehl!
- **Empfehlung:** Standardmäßig im Benutzer-Konfigurationsverzeichnis speichern (`%APPDATA%\Krypthor\vaults.json` unter Windows, `$XDG_CONFIG_HOME/krypthor/vaults.json` bzw. `~/.config/krypthor/vaults.json` unter Linux/macOS), mit Fallback auf `./vaults.json` falls lokal vorhanden, und Schreibfehler zurückgeben statt mit `let _ =` zu verwerfen.

### L2 – Debug-Prints auf `stdout`, Modulo-Bias & Formatierung
- **Stellen:** `src/vault.rs:364-445` (`create_vault`), `src/vault.rs:323` (`generate_secure_password`), `src/egui_ui.rs:711`, `src/fs_fuse.rs:67, 788`
- **Befund:**
  - `create_vault` schreibt `[DEBUG]`-Ausgaben auf `stdout` (stört TUI-Darstellung und `--json`-Ausgaben).
  - `CHARSET[(*b as usize) % CHARSET.len()]` in `generate_secure_password` hat leichten Modulo-Bias (`256 % 69 != 0`).
  - `cargo fmt --check` meldet kleine Formatierungsabweichungen in `src/egui_ui.rs` und `src/fs_fuse.rs`.
- **Empfehlung:** `[DEBUG]`-`println!` entfernen, Rejection-Sampling / `rand::Rng::random_range(0..CHARSET.len())` nutzen und `cargo fmt` einmal über das gesamte Repo laufen lassen.

---

## 5. Empfohlene Umsetzungsreihenfolge (Roadmap)

> **Guardrail (dauerhaft, keine Einzelaufgabe):** `B1` – Den lokalen `winit = { path = "../vendor/winit" }`-Override in `Cargo.toml` / `Cargo.lock` niemals mitcommitten.

1. ~~**Priorität 1 – Sofortmaßnahme gegen Browser-Exfiltration (`C2`):**~~ **[ERLEDIGT am 2026-12-09]**
   - ~~`CorsLayer::permissive()` entfernen, `Host`- und `Origin`/`Sec-Fetch-Site`-Header strikt gegen die lokale Bind-Adresse (`127.0.0.1:<port>` / `localhost:<port>`) prüfen (Schutz gegen Cross-Origin-Fetch, CSRF und DNS-Rebinding).~~
   - ~~`preview_file_handler` mit `Content-Security-Policy: sandbox` und `X-Content-Type-Options: nosniff` absichern.~~
   - ~~Daemon-Auth-Token / `SameSite=Strict`-Session-Auth einführen und für `/api/vaults/recovery_key` eine explizite Passwort-Bestätigung verlangen.~~
2. **Priorität 2 – Kryptographisches Dateiformat & Header (`C1` + `H1` + `M1`):**
   - `PAYLOAD_VERSION_2` ohne AES-GCM-Nonce-Reuse einführen, unkomprimierte Dateigröße authentifiziert im Header speichern (löst zugleich `H1` in FUSE und `M1` durch Header-only-Listing) inkl. Read-Fallback für `v1`/`v0` und Migration.
3. **Priorität 3 – Datenintegrität & Speicherhärtung (`H2`, `H3`, `H4`, `H5`):**
   - `H2` (zentrales Pfad-Sanitizing + Header-Pfad-Abgleich in `read_file`), `H3` (echte kryptographische Recovery-Key-Verifikation), `H4` (FUSE-Rename Write-before-Delete), `H5` (`zeroize` für Schlüssel und Passwörter).
4. **Priorität 4 – Installer-/Plattform-Praxis & Aufräumarbeiten (`L1`, `M2`, `L2`):**
   - `L1` (`vaults.json` nach `%APPDATA%\Krypthor` bzw. `~/.config/krypthor` verlegen, damit der MSI-Installer unter `C:\Program Files\...` schreiben kann), `M2` (Upload-Limit & Zstd-Decode-Limit), `L2` (`[DEBUG]`-Prints entfernen, Modulo-Bias, `cargo fmt`).
