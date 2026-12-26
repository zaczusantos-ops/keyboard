<div align="center">

# ⌨️ Linux Keyboard Matrix Short-Circuit Diagnostic (`evdev`)

**Diagnóstico de baixo nível para curtos elétricos e repique (*chatter*) na matriz física de teclados via Linux `evdev`**  
*Low-level zero-dependency Python 3 CLI for diagnosing electrical matrix short circuits and key chatter via Linux `evdev`*

[![Python 3](https://img.shields.io/badge/Python_3-Stdlib_Only-38BDF8?style=for-the-badge&logo=python&logoColor=0B1020)](./diagnose_keyboard.py)
[![Platform](https://img.shields.io/badge/Platform-Linux_evdev_%2F_ioctl-818CF8?style=for-the-badge&logo=linux&logoColor=white)](#architecture--arquitetura)
[![Safety](https://img.shields.io/badge/Kernel_Safety-SIGALRM_%2B_EVIOCGKEY-F59E0B?style=for-the-badge)](#mecanismos-de-segurança--safety-mechanisms)
[![Layouts](https://img.shields.io/badge/Layouts-ABNT2_%26_US-0B1020?style=for-the-badge)](#cli-options--opções-de-linha-de-comando)

[🇧🇷 Português](#-português) · [🇺🇸 English](#-english)

</div>

---

## 🇧🇷 Português

### Visão Geral

Ferramenta de engenharia de sistemas e diagnóstico de hardware de baixo nível escrita em **Python 3 puro (zero dependências externas)**, projetada originalmente para diagnosticar curtos elétricos na matriz de teclados físicos em **Linux Mint Cinnamon (4 GB RAM)** como **Etapa 1** de um sistema de desambiguação em tempo real (`evdev`/`uinput`).

O script [`diagnose_keyboard.py`](./diagnose_keyboard.py) lê diretamente os eventos brutos do kernel Linux em `/dev/input/eventX` utilizando `struct` (`struct input_event`) e chamadas `fcntl.ioctl` (`EVIOCGID`, `EVIOCGNAME`, `EVIOCGPHYS`, `EVIOCGBIT`, `EVIOCGKEY`, `EVIOCGRAB`), medindo anomalias de hardware com **resolução de microssegundos**.

### O que o Diagnóstico Mede

- **Identificação completa do dispositivo:** caminho `/dev/input/eventX`, caminho físico (`phys`), Vendor/Product IDs e link persistente `/dev/input/by-path/...`.
- **Varredura guiada por blocos (ABNT2 ou US, com/sem Numpad):** testa sistematicamente todas as teclas físicas.
- **Classificação precisa de falhas elétricas:**
  - **Teclas saudáveis:** apenas o keycode esperado.
  - **Curtos na matriz:** múltiplas teclas disparadas simultaneamente, registrando $\Delta t$ (mín/méd/máx em ms), ocorrência no mesmo pacote `SYN_REPORT` vs. pacotes separados, `scancodes` (`MSC_SCAN`), ordem de chegada e consistência em 3 amostras automáticas.
  - **Chatter / Bounce:** repique elétrico involuntário ($\Delta t < 35\text{ ms}$).
  - **Teclas mortas ou ausentes:** salto automático configurável por timeout (`--key-timeout`).

### Mecanismos de Segurança Embutidos

Trabalhar com captura exclusiva de teclado (`EVIOCGRAB`) exige proteção rigorosa contra travamento da sessão gráfica:

- **Zero risco de tecla presa no X11:** consulta `EVIOCGKEY` em loop até confirmar liberação física de todas as teclas antes de ativar ou encerrar `EVIOCGRAB`.
- **Timeout rígido no kernel (`SIGALRM` ≤ 60 s):** cada bloco de captura possui teto intransponível no kernel Linux (45 s–60 s) com pausa preventiva automática (~48 s) e liberação total do teclado entre blocos.
- **Saída de emergência instantânea:** pressionar `ESC` 3 vezes seguidas — ou fechar a janela do terminal com o mouse/touchpad (que permanecem 100% livres) — libera o dispositivo imediatamente.
- **Menus à prova de teclas em curto:** todas as confirmações interativas aceitam apenas `[ENTER]`, `[1]` ou `[2]`.

### Como Executar

```bash
git clone https://github.com/zaczusantos-ops/keyboard.git
cd keyboard
sudo python3 diagnose_keyboard.py
```

### Relatórios Gerados

- `reports/RELATORIO_DIAGNOSTICO.md` — Relatório legível com tabela de curtos, `keycodes`, `scancodes` (`MSC_SCAN`), estatísticas de $\Delta t$ em ms, taxa de `SYN_REPORT` simultâneo e resumo compacto.
- `reports/diagnostico_teclado.json` — Telemetria estruturada em JSON para análise estatística e calibração de filtros/daemons `uinput`.

---

## 🇺🇸 English

### Overview

A low-level systems and hardware-diagnostics utility written in **pure Python 3 (zero external dependencies)**, designed to characterize electrical short circuits in physical laptop/PC keyboard matrices on Linux (originally targeting Linux Mint Cinnamon on 4 GB RAM) as **Stage 1** of a software-level `evdev`/`uinput` real-time key disambiguator.

[`diagnose_keyboard.py`](./diagnose_keyboard.py) communicates directly with `/dev/input/eventX` using Python's standard library (`struct` for native `input_event` unpacking and `fcntl.ioctl` for `EVIOCGID`, `EVIOCGNAME`, `EVIOCGPHYS`, `EVIOCGBIT`, `EVIOCGKEY`, and `EVIOCGRAB`), capturing electrical anomalies at **microsecond kernel timestamp resolution**.

### What It Measures

- **Device fingerprinting:** `/dev/input/eventX`, physical bus path (`phys`), USB/PS2 Vendor & Product IDs, and persistent `/dev/input/by-path/...` symlinks.
- **Guided block-by-block physical matrix scan:** Supports **ABNT2** and **US** physical layouts, with or without Numpad.
- **Electrical fault classification:**
  - **Healthy keys:** single expected keycode.
  - **Matrix short circuits:** simultaneous multi-key triggers with $\Delta t$ statistics (min/mean/max in ms), same-packet vs. split `SYN_REPORT` rate, raw `MSC_SCAN` scancodes, arrival order, and 3-sample repeatability.
  - **Key chatter / bounce:** rapid contact bounce ($\Delta t < 35\text{ ms}$).
  - **Dead / missing keys:** automatic countdown skip (`--key-timeout`).

### Safety Mechanisms

Because exclusive kernel capture (`EVIOCGRAB`) intercepts input from X11/Wayland, multiple fail-safes are enforced:

- **No stuck keys in X11:** polls `EVIOCGKEY` until every physical key is released before acquiring or releasing `EVIOCGRAB`.
- **Kernel-enforced capture lease (`SIGALRM` ≤ 60 s):** hard OS timer per test block with automatic preventive release around ~48 s and full release between blocks.
- **Instant emergency abort:** triple-press `ESC` or close the terminal window with the mouse/touchpad (never grabbed) to restore input immediately.
- **Short-circuit-proof prompts:** interactive setup menus accept only `[ENTER]`, `[1]`, or `[2]`.

### Quick Start

```bash
git clone https://github.com/zaczusantos-ops/keyboard.git
cd keyboard
sudo python3 diagnose_keyboard.py
```

---

## CLI Options / Opções de Linha de Comando

| Flag | Description / Descrição |
| --- | --- |
| `--device /dev/input/eventX` | Explicit input device path / Caminho explícito do dispositivo |
| `--layout {ABNT2,US}` | Physical keyboard layout / Layout físico do teclado |
| `--numpad` / `--no-numpad` | Include or skip numpad block / Incluir ou omitir teclado numérico |
| `--no-grab` | Skip `EVIOCGRAB` (keep events flowing to X11) / Não usar captura exclusiva |
| `--key-timeout 4.5` | Seconds before auto-skipping a dead key / Segundos para pular tecla morta |
| `--block N` | Run only a single block (`1`–`5`) / Executar apenas um bloco específico |
| `--output-dir reports` | Output directory for JSON & Markdown reports / Pasta dos relatórios |

## Architecture / Arquitetura

- [`diagnose_keyboard.py`](./diagnose_keyboard.py) — Standalone Linux `evdev` scanner, safety lease controller, and JSON/Markdown report generator (`~1,500` lines, stdlib-only).

---

<div align="center">

Part of the scientific & engineering portfolio by **[@zaczusantos-ops](https://github.com/zaczusantos-ops)** · **[Portfolio Hub](https://zaczusantos-ops.github.io)**

</div>
