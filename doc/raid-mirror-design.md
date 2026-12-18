# Design-Spezifikation: Krypthor Vault RAID-1 / Mirroring

- **Datum:** 2026-12-16
- **Status:** Implementierung (Phase 1: Core-Engine + CLI + Tests)
- **Ziel:** Dateibasiertes RAID-1 (Spiegelung) über mehrere unabhängige Laufwerke, lokale Ordner, USB-Datenträger oder gemountete Netzlaufwerke (NAS/SMB/NFS) mit Degraded Mode, kryptographischem Self-Healing (Bit-Rot-Schutz) und Tombstone-basiertem Resilver ohne Klartext-Metadaten-Leak.

---

## 1. Architektur-Entscheidungen

| Thema | Entscheidung | Begründung |
|---|---|---|
| **Schreibverhalten bei Offline-Mirror** | **Degraded Mode + Resilver** | Schreib- und Lesevorgänge bleiben nutzbar, solange mindestens ein Replikat erreichbar ist. Ausgefallene Mirrors werden als Warnung gemeldet und später über `resilver` nachgezogen. |
| **Speicherort der Mirror-Zuordnung** | **Lokal in `vaults.json`** (`SavedVault.mirrors`) | Jeder Rechner kann eigene Mount-Pfade nutzen (z. B. `/mnt/nas/vault` unter Linux, `Z:\vault` unter Windows), ohne absolute Pfade in die synchronisierten Vault-Daten zu schreiben. |
| **Bit-Rot & Ausfall beim Lesen** | **Self-Healing + automatisches Failover** | Schlägt Lesen oder AES-256-GCM-Entschlüsselung auf dem Primary fehl, fällt Krypthor automatisch auf das nächste intakte Replikat zurück und repariert beschädigte Replikate atomar (`.tmp` + `rename`). |
| **Lösch-Propagation (keine Zombies)** | **Zero-Knowledge-Manifest (`mirror_state.json`)** | Jedes Replikat führt pro physischem Dateinamen (`<sha256>.c9r`) eine monotone `revision`, Zeitstempel (`updated_at_ms`), `state` (`present` / `deleted`) und Ciphertext-`sha256`. Keine Klartext-Dateinamen im Manifest. |

---

## 2. Datenmodell

### 2.1 Lokale Konfiguration (`vaults.json`)

```json
[
  {
    "name": "Privat",
    "path": "/home/user/vaults/privat",
    "mirrors": [
      "/mnt/nas/krypthor/privat",
      "/media/usb-backup/privat"
    ]
  }
]
```

- Das Feld `mirrors` nutzt `#[serde(default, skip_serializing_if = "Vec::is_empty")]` für vollständige Abwärtskompatibilität mit bestehenden `vaults.json`-Dateien.
- Die effektive Replikatliste eines Vaults ist stets `[primary_path, ...mirrors]` (dedupliziert, ohne Selbstreferenz).

### 2.2 Replikat-Manifest (`<replica>/mirror_state.json`)

```json
{
  "version": 1,
  "masterkey_revision": 2,
  "masterkey_updated_at_ms": 1797450000123,
  "entries": {
    "a1b2...f0.c9r": {
      "state": "present",
      "revision": 3,
      "updated_at_ms": 1797450001456,
      "sha256": "9f86d0..."
    },
    "c3d4...11.c9r": {
      "state": "deleted",
      "revision": 4,
      "updated_at_ms": 1797450002789
    }
  }
}
```

- **Zero-Knowledge:** Es werden ausschließlich die bereits im Verzeichnis `d/` sichtbaren SHA-256-Dateinamen (`*.c9r`) sowie Ciphertext-Hashes gespeichert – keinerlei Klartext-Pfade oder -Inhalte.
- **Atomare Updates:** Änderungen an `mirror_state.json` erfolgen über `.tmp` + `fs::rename`.
- **Alte Bestandsdateien ohne Manifest-Eintrag:** Vorhandene `d/*.c9r`-Dateien ohne Eintrag in `mirror_state.json` werden als implizite `Present { revision: 0, updated_at_ms: mtime_ms }` behandelt.

---

## 3. Kernoperationen (`src/mirror.rs`)

### 3.1 Replikat-Erreichbarkeit (`is_replica_online`)
Ein Replikat gilt als **online**, wenn das Verzeichnis existiert und `masterkey.json` (oder `masterkey.json.bkup`) bzw. `d/` erreichbar ist. Bei nicht gemounteten Netzlaufwerken oder abgesteckten USB-Datenträgern schlägt der Check kontrolliert fehl, ohne das Hauptprogramm abzubrechen.

### 3.2 Schreiben & Löschen im Degraded Mode
- **`write_file_mirrored`:**
  1. Verschlüsselt die Datei einmalig (`encrypt_file_payload_with_compression`) und berechnet `sha256(ciphertext)`.
  2. Ermittelt über alle erreichbaren Replikate die maximale bekannte Revision für `phys_name` (`next_rev = max_rev + 1`).
  3. Schreibt den identischen Ciphertext atomar (`.tmp` + `rename`) in `d/<phys_name>` auf jedes erreichbare Replikat und aktualisiert dessen `mirror_state.json` (`Present`, `next_rev`, `sha256`).
  4. Liefert `ReplicaWriteReport { succeeded, failed }`. Nur wenn `succeeded.is_empty()` gilt, schlägt die Operation mit `Err` fehl; sonst erfolgt ein regulärer Abschluss (bei `!failed.is_empty()` mit Degraded-Warnung).
- **`delete_file_mirrored`:**
  1. Ermittelt `next_rev = max_rev + 1` über alle erreichbaren Replikate.
  2. Löscht `d/<phys_name>` auf allen erreichbaren Replikaten und schreibt `Deleted { revision: next_rev }` in `mirror_state.json` (Tombstone).
- **`change_vault_password_mirrored`:**
  1. Entsperrt den Master-Key über das erste intakte Replikat (`unlock_vault_mirrored`).
  2. Re-verschlüsselt `masterkey.json` einmalig (gleicher Salt/Ciphertext auf allen Replikaten) und schreibt ihn atomar (inkl. `.bkup`) auf alle erreichbaren Replikate mit erhöhter `masterkey_revision`.

### 3.3 Lesen mit Failover & Self-Healing (`read_file_mirrored`)
1. Iteriert über alle Replikate (Primary zuerst, dann Mirrors).
2. Liest `d/<phys_name>` und prüft kryptographisch via `decrypt_file_payload(master_key, &payload)` sowie Abgleich `decrypted_path == relative_path`.
3. Bei I/O-Fehler, fehlender Datei oder AEAD-Fehlschlag (**Bit-Rot / Manipulationsversuch**) wird das Replikat als defekt vorgemerkt und automatisch das nächste Replikat probiert.
4. Sobald eine authentifizierte Kopie gefunden wurde, werden alle zuvor als defekt/fehlend erkannten **erreichbaren** Replikate atomar mit dem verifizierten Ciphertext repariert (**Self-Healing**) und in `ReadResult { content, source_replica, healed_replicas }` protokolliert.

### 3.4 Resilver / Sync (`resilver_vault`)
Für die Vereinigungsmenge aller `phys_name`-Einträge (aus `d/*.c9r` und `mirror_state.json`) über alle **online** Replikate:
1. **Authentizitätsfilter (falls `master_key` vorliegt):** Jede vorhandene `d/<phys_name>`-Datei wird kryptographisch gegen `master_key` (`decrypt_file_payload` + `get_physical_filename`-Check) validiert. Korrupte Dateien werden als **ungültig** eingestuft und können niemals als Quelle gewinnen.
2. **Gewinner-Entscheidung:**
   - Ein gültiges `Present` oder ein `Deleted`-Tombstone mit höherer `(revision, updated_at_ms)` gewinnt.
   - Ein korruptes `Present` verliert immer gegen jedes kryptographisch intakte `Present` auf einem anderen Replikat.
   - Bei einem **Tombstone-Sieg (`Deleted`)**: Alle Replikate, die `d/<phys_name>` noch besitzen, löschen die Datei und übernehmen den Tombstone (keine Zombie-Dateien).
   - Bei einem **`Present`-Sieg**: Alle Replikate, denen die Datei fehlt oder deren Kopie korrupt bzw. veraltet (abweichender `sha256`/niedrigere Revision) ist, erhalten atomar die verifizierte Gewinner-Datei und den aktualisierten Manifest-Eintrag.
3. **`masterkey.json`-Abgleich:** Das erreichbare Replikat mit der höchsten `masterkey_revision` (und validem `MasterKeyFile`) synchronisiert veraltete oder defekte `masterkey.json`-Dateien (inkl. `.bkup`) auf den übrigen Replikaten.
4. Unterstützt `--dry-run` (ermittelt geplante Kopien, Heilungen und Löschungen ohne Dateisystem-Änderungen).

---

## 4. CLI-Schnittstelle (Phase 1)

Neuer Subcommand `krypthor mirror`:
- `krypthor mirror add --path <vault> --mirror <mirror_dir> [--password ...] [--keyfile ...] [--no-sync]`
- `krypthor mirror remove --path <vault> --mirror <mirror_dir>`
- `krypthor mirror list --path <vault> [--json]`
- `krypthor mirror status --path <vault> [--password ...] [--keyfile ...] [--json]`
- `krypthor mirror resilver --path <vault> [--password ...] [--keyfile ...] [--dry-run] [--json]`

Bestehende CLI-Operationen (`put`, `cat`, `rm`, `mv`, `cp`, `mkdir`, `ls`, `find`, `grep`, `stats`, `hash`, `export`, `import`, `diff`, `change-password`, `trash ...`, `recovery-key`, `backup-key`, `verify`) nutzen bei konfigurierten Mirrors automatisch die gespiegelten Replikate (`resolve_vault_replicas`) inkl. Failover beim Lesen/Entsperren und Degraded-Mode-Warnung beim Schreiben.

---

## 5. Ausblick (Phase 2)
- Integration in Web-Dashboard (`src/web_server.rs`, `src/web/index.html`: Mirror-Status-Badge `Healthy`/`Degraded`, Add/Remove/Resilver UI)
- Integration in Desktop-GUI (`src/egui_ui.rs`) und TUI (`src/tui_app.rs`)
- Hintergrund-Health-Check / automatisches Resilver beim Wiederverbinden eines Laufwerks
