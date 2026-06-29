# Forensic Suite v2.7 – NAS-/Docker-Betrieb

## Persistente Daten

Alle veränderlichen Daten befinden sich unter `data/`:

- `data/input`
- `data/output`
- `data/reports`
- `data/logs`
- `data/projects`
- `data/settings.json`

Jobs, Checkpoints und Ergebnisse bleiben dadurch auch bei einem
Container-Neustart oder Update erhalten.

## Erster Start auf dem NAS

```bash
cp .env.nas .env
chmod 600 .env

mkdir -p \
  data/input \
  data/output/work \
  data/reports \
  data/logs \
  data/projects

./nas_manage.sh start
./nas_manage.sh logs
```

## Zugriff

Die Standardkonfiguration bindet den Dienst ausschließlich an
`127.0.0.1:8765`. Für Zugriff über Reverse Proxy oder privates Netzwerk
muss `FORENSIC_BIND_IP` bewusst angepasst werden. Das API-Token aus
`.env` darf nicht veröffentlicht werden.

## Ressourcenbegrenzung

```text
FORENSIC_CPU_LIMIT=2.0
FORENSIC_MEMORY_LIMIT=4g
FORENSIC_SHM_SIZE=512m
```

Zusätzlich arbeitet im Container der Hardware-Governor der Suite.

## Eingabedateien

Dokumente gehören nach `data/input/`.

## Verwaltung

```bash
./nas_manage.sh start
./nas_manage.sh status
./nas_manage.sh logs
./nas_manage.sh health
./nas_manage.sh token
./nas_manage.sh stop
```
