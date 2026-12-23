# Keyboard Matrix Short-Circuit Fix & Real-Time Disambiguator (`evdev`/`uinput`)

Ferramentas de baixo nível para diagnóstico e correção via software de curtos elétricos na matriz do teclado físico em Linux Mint Cinnamon (4 GB RAM).

## Etapa 1 — Diagnóstico Completo do Teclado (`diagnose_keyboard.py`)

Script puro em Python 3 (zero dependências externas; lê diretamente `/dev/input/eventX` via `struct` + `fcntl.ioctl`).

### Como executar no Linux Mint

```bash
git clone https://github.com/zaczusantos-ops/keyboard.git
cd keyboard
sudo python3 diagnose_keyboard.py
```

*(Caso já tenha clonado o repositório: `cd keyboard && git pull && sudo python3 diagnose_keyboard.py`)*

### Mecanismos de Segurança Embutidos
- **Zero risco de tecla presa no X11:** verifica `EVIOCGKEY` até todas as teclas estarem fisicamente soltas antes de iniciar ou encerrar `EVIOCGRAB`.
- **Timeout rígido no kernel (`SIGALRM` ≤ 60s):** cada bloco de captura possui teto intransponível no kernel Linux (45s–60s) com pausa preventiva automática aos ~48s e liberação total entre blocos.
- **Abortagem instantânea:** pressionar `ESC` 3 vezes rápidas (ou fechar o terminal com o touchpad/mouse, que permanece livre o tempo todo) libera o teclado imediatamente.
- **Menus à prova de teclas em curto:** todas as perguntas de configuração aceitam apenas `[ENTER]`, `[1]` ou `[2]`, sem exigir digitar `G`, `B`, `H`, `N` ou `Espaço`.

### Saídas Geradas
- `reports/RELATORIO_DIAGNOSTICO.md` — Relatório legível completo com tabela de curtos, `keycodes`, `scancodes` (`MSC_SCAN`), `Δt` (mín/méd/máx em ms), taxa de pacote `SYN_REPORT` simultâneo e ordem de chegada.
- `reports/diagnostico_teclado.json` — Telemetria estruturada completa para alimentar a arquitetura da Etapa 2 e o daemon da Etapa 3.