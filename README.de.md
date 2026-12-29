<div align="center">

[English](README.md) · **Deutsch**

# 🛡️ Beszel Fail2ban Collector

**Fail2ban-Metriken als Diagramme in [Beszel](https://beszel.dev): read-only, ohne zusätzlichen Port und ohne IPs in der Metrikdatei.**

![Version](https://img.shields.io/badge/version-0.6-5b8def?style=flat-square)
![Python](https://img.shields.io/badge/python-%E2%89%A53.8-3776ab?style=flat-square&logo=python&logoColor=white)
![systemd](https://img.shields.io/badge/systemd-timer-3fbfa0?style=flat-square)
![Tests](https://img.shields.io/badge/tests-21%20bestanden-3fbf7f?style=flat-square)
![Beszel](https://img.shields.io/badge/Beszel-Custom%20Metrics%20(PR%20%232562)-e0a33a?style=flat-square)

<img src="docs/mockup.de.svg" alt="Mockup: vier Fail2ban-Liniendiagramme im Custom-Tab von Beszel" width="100%">

<sub>Mockup mit Beispieldaten im Stil der Custom-Diagramme aus PR #2562: 4 der 10 Diagramme, Titel und Legenden so, wie <code>--agent-config</code> sie erzeugt. Benötigt einen Beszel-Build mit Custom Metrics (siehe <a href="#3-experimentelle-diagramme-nicht-auf-dem-produktions-hub">Abschnitt 3</a>).</sub>

</div>

---

## ✨ Funktionen

| | |
|---|---|
| 📊 **Metriken je Jail** | Aktive Sperren, Fehlversuche und kumulative Zähler für jedes Jail |
| 🌍 **Herkunft nach Land** | Eindeutige gesperrte IPs nach Land, lokal per GeoIP (DB-IP Lite), ohne Daten an Dritte |
| 🔒 **Read-only und abgesichert** | Nur `fail2ban-client status`-Abfragen, systemd-Sandbox, keine IP-Adressen in der Metrikdatei |
| ⚙️ **Agent-Konfiguration auf Knopfdruck** | `--agent-config` erzeugt die Beszel-Konfiguration mit lesbaren Legendennamen |
| 🐳 **Docker-Vorlage** | Dockerfile und Compose-Datei für den Custom-Build, Docker-Zugriff nur über einen lesenden Socket-Proxy |
| ✅ **Robust** | Atomares Schreiben, bei Fehlern `fail2ban_collection_success 0` statt falscher Nullwerte |

## 🧭 Architektur

```text
┌──────────────────────── Proxmox-Host ────────────────────────┐
│  Fail2ban ──status──▶ beszel-fail2ban.py (systemd-Timer)     │
│                           │ schreibt atomar                  │
│                           ▼                                  │
│          /var/lib/beszel-fail2ban/metrics.prom               │
│                           │ liest                            │
│                           ▼                                  │
│                  nativer Beszel-Agent ───────────┐           │
└──────────────────────────────────────────────────│───────────┘
                                                   │ WebSocket
┌──────────── Docker-VM ────────────┐              ▼
│  Docker-Agent ─────────────────────────────▶  Beszel-Hub
└───────────────────────────────────┘
```

- **Proxmox-Host:** Fail2ban, Python-Collector (systemd-Timer), nativer Beszel-Agent.
- **Docker-VM:** bestehender Docker-Agent; der Hub bleibt an seinem bisherigen Standort.
- Beide Agenten werden als getrennte Systeme am selben Hub registriert. Keine VM-Freigaben, kein zusätzlicher Metrics-HTTP-Port, kein Fail2ban-Socket im Gast.

## 📌 Status

> [!NOTE]
> Stand 09.12.2026: stabile Beszel-Version 0.21.2. Der Custom-Metrics-PR [henrygd/beszel#2562](https://github.com/henrygd/beszel/pull/2562) ist offen. Die Metriken können bereits lokal erfasst werden; **Diagramme benötigen einen kompatiblen Agenten UND Hub.** Dieses Paket enthält keine Beszel-Binaries.

- 21 Python-Tests mit simulierten Daten bestanden. Seit v0.4 Ende-zu-Ende getestet (09.12.2026) auf einem Debian-Docker-Host mit Fail2ban: Collector → Custom-Build von PR #2562 (Commit 9e25d0f) → Diagramme in einer separaten Test-Instanz des Hubs.

<details>
<summary><b>Änderungen je Version</b></summary>

- **v0.6:** Sperren und Fehlversuche von öffentlichen IP-Adressen als Summen für 24 Stunden, 7 und 30 Tage sowie je Jail (7 Tage), gelesen aus dem Fail2ban-Log samt rotierter Dateien.
- **v0.5.1:** Compose-Vorlage gehärtet: Der Agent spricht Docker nur noch über einen lesenden `docker-socket-proxy` an (kein `docker.sock`-Mount mehr), der Hub hängt in einem eigenen Proxy-Netz `beszel-proxy` statt in einem mit anderen Diensten geteilten Netz. Collector-Code unverändert.
- **v0.5:** Herkunft der gesperrten IPs nach Land (GeoIP, lokal mit DB-IP Lite), siehe [Abschnitt 4a](#4a-herkunft-nach-land-geoip-ab-v05).
- **v0.4:** `--agent-config` erzeugt die Agent-Konfiguration mit lesbaren Legendennamen je Jail; Dockerfile und Compose-Vorlage für den Custom-Build unter `beszel-custom/`.

</details>

## 🚀 Schnellstart

Als root auf dem Fail2ban-Host, im Repo-Verzeichnis:

```sh
apt install python3-maxminddb   # optional, für GeoIP
python3 -m unittest -v test_collector test_check_metrics
sh ./install.sh
python3 /usr/local/libexec/beszel-fail2ban-check.py
```

Details und Voraussetzungen stehen in den folgenden Abschnitten.

## 📚 Inhalt

1. [Nativen Agenten installieren](#1-nativen-agenten-installieren-stabil-unabhängig-vom-collector)
2. [Collector installieren/aktualisieren](#2-collector-direkt-auf-proxmox-installierenaktualisieren)
3. [Experimentelle Diagramme](#3-experimentelle-diagramme-nicht-auf-dem-produktions-hub)
   - [3a. Custom-Build als Docker-Test-Instanz](#3a-custom-build-als-docker-test-instanz-v04-erprobt)
4. [Metriken und Bedeutung](#4-metriken-und-bedeutung)
   - [4a. Herkunft nach Land (GeoIP)](#4a-herkunft-nach-land-geoip-ab-v05)
5. [Entfernen](#5-entfernen)

---

## 1. Nativen Agenten installieren (stabil, unabhängig vom Collector)

In der vorhandenen Beszel-Weboberfläche ein neues System anlegen (z. B. PVE-EliteDesk), nicht den bestehenden VM-Eintrag ändern. Als Host die interne Management-IP von Proxmox verwenden. Den Linux-Binary-Installationsbefehl aus der Oberfläche kopieren und auf dem Proxmox-Host ausführen. Er enthält die individuellen Verbindungsdaten. Vor Ausführung das Installationsskript prüfen. Bei bestehendem nativen Agenten diesen Schritt überspringen. Passende Version zum Hub auswählen, keine experimentellen Updates auf Produktion erzwingen.

Offizielle Anleitung: https://beszel.dev/guide/agent-installation

Prüfen:

```sh
systemctl is-active beszel-agent
systemctl show beszel-agent -p User -p FragmentPath
```

Für eine ausgehende WebSocket-Verbindung benötigt der Agent die erreichbare Hub-URL und seinen eigenen Token. Für SSH-Fallback (Standardport 45876) nur den Hub im internen Netz zulassen. Keine Firewall-Regeln werden von diesem Paket geändert. Wenn WebSocket bereits funktioniert, kann optional `agent-websocket.example.conf` als systemd-Drop-in eingerichtet werden (Agent-Variable DISABLE_SSH=true, ab 0.18.4). Nicht die globale Hub-Einstellung verändern. Nach Änderung neu starten und Verbindung prüfen; bei Problemen Drop-in entfernen. Tokens nie posten.

## 2. Collector direkt auf Proxmox installieren/aktualisieren

Als root auf Proxmox (nicht in der VM) entpacken und in dieses Verzeichnis wechseln. Python >= 3.8, systemd und Fail2ban müssen vorhanden sein. Vorher Code prüfen.

```sh
pveversion
python3 --version
fail2ban-client status
python3 -m unittest -v test_collector test_check_metrics
python3 ./beszel-fail2ban.py
sh ./install.sh
systemctl is-active beszel-fail2ban.timer
python3 /usr/local/libexec/beszel-fail2ban-check.py
```

Für GeoIP vorher `apt install python3-maxminddb` (Debian/Proxmox). Der Installer richtet dann zusätzlich den monatlichen Datenbank-Download ein; ohne das Modul läuft alles andere unverändert. Der Installer aktualisiert auch v0.2–v0.4 an denselben Pfaden. Die Fail2ban-Konfiguration und Beszel-Daten werden nicht geändert. Der Collector läuft als root, um den vorhandenen lokalen Fail2ban-Socket abzufragen, führt nur status-Abfragen aus und ist durch systemd eingeschränkt. Die Datei wird atomar ersetzt, enthält keine IP-Adressen und ist lokal lesbar (0644). Bei Fehlern wird nur `fail2ban_collection_success 0` geschrieben, keine falschen Nullwerte. Der Timer plant einen neuen Lauf 30 Sekunden nach Ende des letzten Laufs.

Wenn der offizielle Agent mit dem Standardbenutzer `beszel` läuft:

```sh
runuser -u beszel -- python3 /usr/local/libexec/beszel-fail2ban-check.py
```

Der Check prüft Alter, Erfolgsstatus, Jail-Serien, Summen und 64-KiB-Limit der vorgeschlagenen Beszel-Schnittstelle. Er läuft nicht automatisch als zusätzlicher Dienst. Bei abweichendem Agentbenutzer entsprechend anpassen. Er prüft Dateirechte unter dieser UID, nicht den vollständigen systemd-Sandbox-Kontext.

Bei Fehlern: `journalctl -u beszel-fail2ban.service -n 30 --no-pager`.

## 3. Experimentelle Diagramme (NICHT auf dem Produktions-Hub)

> [!WARNING]
> Der offene PR ist kein offizieller Release. Nur in einer separaten Test-Instanz mit eigener Datenbank und eigenen Tokens verwenden.

Zunächst in separater Test-VM mit eigener Beszel-Datenbank und eigenen Tokens testen. Der offene PR ist kein offizieller Release. Den Quellcode vor dem Build prüfen. Auf einer Build-VM mit Git, Make, Go in der vom go.mod verlangten Version und Bun oder Node/npm:

```sh
git clone --branch custom-metrics --single-branch https://github.com/juliolins/beszel.git beszel-custom-test
cd beszel-custom-test
git rev-parse HEAD
make build-agent build-hub OS=linux ARCH=amd64 NVML=false
ls -l build/
```

Der Makefile-Entwurf erzeugt `build/beszel-agent_linux_amd64` und `build/beszel_linux_amd64`. Commit-ID notieren. Build nicht in dieser Entwicklungsumgebung ausgeführt. Quellen: https://github.com/juliolins/beszel/blob/custom-metrics/Makefile und https://beszel.dev/guide/compiling. Bei anderer Architektur entsprechend anpassen. Hub mit separatem Datenverzeichnis und internem Test-Port starten (Optionen mit `serve --help` prüfen), im Test-Hub ein Testsystem registrieren. Experimentellen Agenten zuerst mit synthetischen Metriken in der Test-VM prüfen, nicht auf dem produktiven Hypervisor. Den alten Docker-Agenten und Hub unverändert lassen.

Beispiel `config.native.example.yml` ist für den nativen Agenten auf dem Fail2ban-Host vorgesehen. Für den Test kann der Pfad auf eine lokale Testdatei geändert werden. Beispielkonfiguration erst anwenden, wenn kompatible Binaries vorliegen. Das normale Agent-Datenverzeichnis ist meist `/var/lib/beszel-agent`; die PR-Version liest daraus `config.yml` oder den Pfad aus `CONFIG`. Bei vorhandener Konfiguration die Quellen integrieren, nicht überschreiben. Alternativ `agent-config.example.conf` als systemd-Drop-in nutzen und die YAML-Datei unter dem darin angegebenen Pfad ablegen, sofern keine anderen CONFIG-Einstellungen verloren gehen.

Dokumentationsentwurf: https://github.com/juliolins/beszel-docs/blob/custom-metrics/en/guide/custom-metrics.md. Die Quellen verwenden unterschiedliche Include-Filter für getrennte Charts; die genaue Darstellung ist noch nicht getestet. `max_series: 128` reicht für 3 globale + 4 Serien je Jail (bis 31 Jails); PR-Maximum 256. Die Datei sollte nach spätestens 90 Sekunden ohne Aktualisierung als veraltet gelten. Kein Mount in der VM erforderlich.

## 3a. Custom-Build als Docker-Test-Instanz (v0.4, erprobt)

Wenn Fail2ban direkt auf dem Docker-Host läuft, lässt sich der PR als eigener Hub und Agent in Docker betreiben, getrennt vom Produktions-Hub:

```sh
git clone --branch custom-metrics --single-branch https://github.com/juliolins/beszel.git beszel-cm
cp beszel-custom/Dockerfile.cm beszel-cm/ && cd beszel-cm
git rev-parse --short HEAD   # Tag entsprechend anpassen
docker build -f Dockerfile.cm --target hub   -t beszel-cm:cm-9e25d0f .
docker build -f Dockerfile.cm --target agent -t beszel-cm-agent:cm-9e25d0f .
```

Das Dockerfile baut die Web-Oberfläche mit Bun, führt die Go-Tests der betroffenen Pakete aus und erzeugt Hub- und Agent-Image (scratch). `beszel-custom/compose.example.yml` startet beide; der Agent liest `/var/lib/beszel-fail2ban` schreibgeschützt und verbindet sich per WebSocket. Docker-Daten holt er über `DOCKER_HOST=tcp://127.0.0.1:23750` von einem `tecnativa/docker-socket-proxy`, der nur GET-Anfragen auf Container, Images, Info und Version erlaubt; ein `docker.sock:ro`-Mount wäre trotz `:ro` voller Zugriff auf die Docker-API. Hinweis: Auch über den Proxy sieht der Agent die Umgebungsvariablen der Container (`GET /containers/<id>/json`). Das Netz `beszel-proxy` vorher mit `docker network create beszel-proxy` anlegen und nur Hub und Reverse Proxy darin betreiben. Für die Anmeldung des Agenten einen permanenten Universal Token (Collection `universal_tokens`) anlegen; der Hub erstellt das System beim ersten Kontakt. Den öffentlichen Hub-Schlüssel liefert `ssh-keygen -y -f hub-data/id_ed25519`.

Agent-Konfiguration mit Legendennamen für die aktuellen Jails erzeugen (bei neuen oder entfernten Jails erneut ausführen, der Agent lädt sie ohne Neustart):

```sh
python3 /usr/local/libexec/beszel-fail2ban.py --agent-config /PFAD/agent-data/config.yml
```

Der Agent identifiziert eine neue Messung anhand der Änderungszeit der Datei. Die Counter `fail2ban_*_total` werden mit `counters: delta` als Zuwachs je Messintervall angezeigt. Bekannt: Der PR-Test `TestCustomMetricsCountersPerInterval` scheitert auf Linux-Dateisystemen mit grober mtime-Auflösung, weil er die Datei mehrmals innerhalb weniger Millisekunden schreibt; für Producer mit Sekundenabstand ohne Bedeutung.

## 4. Metriken und Bedeutung

| Metrik | Bedeutung |
|---|---|
| `fail2ban_collection_success` | 1 bei vollständiger Abfrage, 0 bei erkanntem Fehler, fehlend bei veralteter Datei |
| `fail2ban_jails` | Zahl der aktiven Jails |
| `fail2ban_active_bans` | Summe aktiver Sperren, keine eindeutigen IPs |
| `fail2ban_currently_banned`, `fail2ban_currently_failed` | Werte pro Jail |
| `fail2ban_banned_total`, `fail2ban_failed_total` | kumulative Jail-Zähler, können sich zurücksetzen |
| `fail2ban_external_bans{window="24h"}`, `fail2ban_external_failures` | Sperren und Fehlversuche öffentlicher IP-Adressen in 24 Stunden, 7 und 30 Tagen, ohne `recidive`; der eigene Anschluss zählt mit. Reicht nur so weit zurück, wie logrotate die Logs aufhebt. Fehlt, wenn Fail2ban nicht nach `/var/log/fail2ban.log` schreibt (anderer Pfad: `--log`) |
| `fail2ban_external_bans_by_jail`, `fail2ban_external_failures_by_jail` | dasselbe je Jail, letzte 7 Tage |

Rohwerte der Zähler sind keine Tagesstatistik; langfristige Beszel-Rollups mitteln Werte. IP-Listen und exakte Tageszahlen aus Logs sind nicht implementiert.

Der normale Agent kann bereits systemd-Dienststatus für Fail2ban anzeigen. Dies ersetzt nicht die geplanten numerischen Charts.

## 4a. Herkunft nach Land (GeoIP, ab v0.5)

| Metrik | Bedeutung |
|---|---|
| `fail2ban_banned_ips` | eindeutige, aktuell gesperrte IPs über alle Jails (eine IP in `sshd` und `recidive` zählt einmal) |
| `fail2ban_banned_ips_by_country{country="CN"}` | dieselben IPs nach Land (ISO-Code): die 10 häufigsten Länder einzeln, der Rest als `other`, nicht zuordenbare/private Adressen als `unknown` |
| `fail2ban_geoip_available` | 1, wenn die Länderdatenbank geöffnet werden konnte. Fehlt sie, fehlen nur die Länderwerte; `fail2ban_collection_success` bleibt unberührt |

Die IPs stammen aus der `Banned IP list` der ohnehin abgefragten Jail-Status. Die Zuordnung erfolgt lokal mit der Datenbank „IP to Country Lite“ von DB-IP (`/var/lib/beszel-fail2ban/geoip/dbip-country-lite.mmdb`); es werden keine IPs an Dritte gesendet und keine IPs in die Metrikdatei geschrieben. Aktualisierung: `beszel-fail2ban-geoip.timer` (monatlich am 3., Download von download.db-ip.com, Prüfung vor dem atomaren Austausch). Manuell: `systemctl start beszel-fail2ban-geoip.service`.

`--agent-config` trägt deutsche Ländernamen aus der Datenbank als Legendennamen ein (Laufzeit ca. 10–15 s). Es zählen nur aktive Sperren; Auswertungen über längere Zeiträume (z. B. „letzte 7 Tage nach Land“) zeigt der Beszel-Verlauf dieser Werte, nicht die Fail2ban-Historie.

IP Geolocation by [DB-IP](https://db-ip.com), lizenziert unter [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## 5. Entfernen

Als root auf Proxmox:

```sh
systemctl disable --now beszel-fail2ban.timer beszel-fail2ban-geoip.timer
systemctl stop beszel-fail2ban.service beszel-fail2ban-geoip.service
rm /etc/systemd/system/beszel-fail2ban.service /etc/systemd/system/beszel-fail2ban.timer
rm -f /etc/systemd/system/beszel-fail2ban-geoip.service /etc/systemd/system/beszel-fail2ban-geoip.timer
systemctl daemon-reload
rm -f /usr/local/libexec/beszel-fail2ban.py /usr/local/libexec/beszel-fail2ban-check.py
rm -f /usr/local/libexec/beszel-fail2ban-geoip-update.sh
rm -rf /var/lib/beszel-fail2ban
```

> [!TIP]
> Nur selbst hinzugefügte Metrikquellen/Drop-ins aus dem Agenten entfernen, falls verwendet, und diesen neu starten. Den nativen Agenten für Host-Monitoring behalten. Fail2ban und Docker bleiben unverändert.

---

<div align="center"><sub>IP Geolocation by <a href="https://db-ip.com">DB-IP</a> (CC BY 4.0) · MIT-Lizenz · Kein offizielles Beszel-Projekt</sub></div>
