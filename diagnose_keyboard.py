#!/usr/bin/env python3
"""
ETAPA 1 — Diagnóstico Completo de Matriz de Teclado Físico (Linux evdev)
========================================================================
Ferramenta de baixo nível (zero dependências externas; usa apenas a stdlib do
Python 3 comunicando direto com /dev/input/eventX via struct + fcntl.ioctl)
projetada para Linux Mint Cinnamon (4 GB RAM).

O que este script mede:
1. Identificação exata do teclado interno (/dev/input/eventX, phys, vendor/product
   e link persistente /dev/input/by-path/...).
2. Teste guiado por blocos de todas as teclas físicas (ABNT2 ou US, com ou sem Numpad).
3. Detecção com resolução de microssegundos de:
   - Teclas saudáveis (1 keycode esperado).
   - Curtos na matriz (múltiplas teclas disparadas simultaneamente, Δt em ms,
     mesmo pacote SYN_REPORT ou pacotes distintos, ordem de chegada e consistência
     em 3 amostras automáticas).
   - Chatter / bounce (repique elétrico < 35 ms).
   - Teclas mortas ou ausentes no layout físico (auto-skip por contagem regressiva).
4. Segurança obrigatória ao usar captura exclusiva (EVIOCGRAB):
   - Espera liberação física total das teclas (EVIOCGKEY == 0) antes de ativar
     o grab (evita o bug clássico de repetição infinita do ENTER no X11).
   - Divisão em blocos curtos com TIMEOUT AUTOMÁTICO DE KERNEL (SIGALRM de 45s a 60s)
     por bloco e liberação automática do teclado entre blocos e no encerramento.
   - Saída de emergência instantânea pressionando ESC 3 vezes seguidas (ou fechando
     a janela do terminal com o touchpad/mouse, que permanece 100% livre).
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import glob
import json
import os
import re
import select
import signal
import statistics
import struct
import sys
import termios
import time
import tty
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constantes do subsistema Linux Input (<linux/input.h> / <linux/input-event-codes.h>)
# ---------------------------------------------------------------------------
EV_SYN = 0x00
EV_KEY = 0x01
EV_MSC = 0x04

SYN_REPORT = 0x00
MSC_SCAN = 0x04

KEY_RELEASE = 0
KEY_PRESS = 1
KEY_REPEAT = 2

# Formato nativo de struct input_event: struct timeval (long, long), __u16, __u16, __s32
EVENT_FORMAT = "llHHi"
EVENT_SIZE = struct.calcsize(EVENT_FORMAT)

# Macros _IOC do Linux (<asm-generic/ioctl.h>)
_IOC_WRITE = 1
_IOC_READ = 2


def _IOC(direction: int, ioc_type: str, nr: int, size: int) -> int:
    return (direction << 30) | (size << 16) | (ord(ioc_type) << 8) | nr


EVIOCGID = _IOC(_IOC_READ, "E", 0x02, 8)
EVIOCGNAME_256 = _IOC(_IOC_READ, "E", 0x06, 256)
EVIOCGPHYS_256 = _IOC(_IOC_READ, "E", 0x07, 256)
EVIOCGRAB = _IOC(_IOC_WRITE, "E", 0x90, 4)


def EVIOCGBIT(ev_type: int, length: int) -> int:
    return _IOC(_IOC_READ, "E", 0x20 + ev_type, length)


def EVIOCGKEY(length: int) -> int:
    return _IOC(_IOC_READ, "E", 0x18, length)


# ---------------------------------------------------------------------------
# Tabela completa de Keycodes Linux (fallback embutido + leitura dinâmica do header)
# ---------------------------------------------------------------------------
BUILTIN_KEY_NAMES: Dict[int, str] = {
    0: "KEY_RESERVED",
    1: "KEY_ESC",
    2: "KEY_1",
    3: "KEY_2",
    4: "KEY_3",
    5: "KEY_4",
    6: "KEY_5",
    7: "KEY_6",
    8: "KEY_7",
    9: "KEY_8",
    10: "KEY_9",
    11: "KEY_0",
    12: "KEY_MINUS",
    13: "KEY_EQUAL",
    14: "KEY_BACKSPACE",
    15: "KEY_TAB",
    16: "KEY_Q",
    17: "KEY_W",
    18: "KEY_E",
    19: "KEY_R",
    20: "KEY_T",
    21: "KEY_Y",
    22: "KEY_U",
    23: "KEY_I",
    24: "KEY_O",
    25: "KEY_P",
    26: "KEY_LEFTBRACE",
    27: "KEY_RIGHTBRACE",
    28: "KEY_ENTER",
    29: "KEY_LEFTCTRL",
    30: "KEY_A",
    31: "KEY_S",
    32: "KEY_D",
    33: "KEY_F",
    34: "KEY_G",
    35: "KEY_H",
    36: "KEY_J",
    37: "KEY_K",
    38: "KEY_L",
    39: "KEY_SEMICOLON",
    40: "KEY_APOSTROPHE",
    41: "KEY_GRAVE",
    42: "KEY_LEFTSHIFT",
    43: "KEY_BACKSLASH",
    44: "KEY_Z",
    45: "KEY_X",
    46: "KEY_C",
    47: "KEY_V",
    48: "KEY_B",
    49: "KEY_N",
    50: "KEY_M",
    51: "KEY_COMMA",
    52: "KEY_DOT",
    53: "KEY_SLASH",
    54: "KEY_RIGHTSHIFT",
    55: "KEY_KPASTERISK",
    56: "KEY_LEFTALT",
    57: "KEY_SPACE",
    58: "KEY_CAPSLOCK",
    59: "KEY_F1",
    60: "KEY_F2",
    61: "KEY_F3",
    62: "KEY_F4",
    63: "KEY_F5",
    64: "KEY_F6",
    65: "KEY_F7",
    66: "KEY_F8",
    67: "KEY_F9",
    68: "KEY_F10",
    69: "KEY_NUMLOCK",
    70: "KEY_SCROLLLOCK",
    71: "KEY_KP7",
    72: "KEY_KP8",
    73: "KEY_KP9",
    74: "KEY_KPMINUS",
    75: "KEY_KP4",
    76: "KEY_KP5",
    77: "KEY_KP6",
    78: "KEY_KPPLUS",
    79: "KEY_KP1",
    80: "KEY_KP2",
    81: "KEY_KP3",
    82: "KEY_KP0",
    83: "KEY_KPDOT",
    85: "KEY_ZENKAKUHANKAKU",
    86: "KEY_102ND",
    87: "KEY_F11",
    88: "KEY_F12",
    89: "KEY_RO",
    96: "KEY_KPENTER",
    97: "KEY_RIGHTCTRL",
    98: "KEY_KPSLASH",
    99: "KEY_SYSRQ",
    100: "KEY_RIGHTALT",
    102: "KEY_HOME",
    103: "KEY_UP",
    104: "KEY_PAGEUP",
    105: "KEY_LEFT",
    106: "KEY_RIGHT",
    107: "KEY_END",
    108: "KEY_DOWN",
    109: "KEY_PAGEDOWN",
    110: "KEY_INSERT",
    111: "KEY_DELETE",
    113: "KEY_MUTE",
    114: "KEY_VOLUMEDOWN",
    115: "KEY_VOLUMEUP",
    116: "KEY_POWER",
    117: "KEY_KPEQUAL",
    119: "KEY_PAUSE",
    121: "KEY_KPCOMMA",
    125: "KEY_LEFTMETA",
    126: "KEY_RIGHTMETA",
    127: "KEY_COMPOSE",
    142: "KEY_SLEEP",
    143: "KEY_WAKEUP",
    152: "KEY_SCREENLOCK",
    163: "KEY_NEXTSONG",
    164: "KEY_PLAYPAUSE",
    165: "KEY_PREVIOUSSONG",
    166: "KEY_STOPCD",
    172: "KEY_HOMEPAGE",
    183: "KEY_F13",
    184: "KEY_F14",
    185: "KEY_F15",
    217: "KEY_SEARCH",
    224: "KEY_BRIGHTNESSDOWN",
    225: "KEY_BRIGHTNESSUP",
    226: "KEY_MEDIA",
    240: "KEY_UNKNOWN",
    464: "KEY_FN",
}


def load_key_names() -> Dict[int, str]:
    table = dict(BUILTIN_KEY_NAMES)
    header = Path("/usr/include/linux/input-event-codes.h")
    if header.is_file():
        try:
            content = header.read_text(encoding="utf-8", errors="ignore")
            for name, raw_val in re.findall(
                r"^#define\s+(KEY_[A-Z0-9_]+)\s+(0x[0-9a-fA-F]+|\d+)",
                content,
                flags=re.MULTILINE,
            ):
                val = int(raw_val, 0)
                if val not in table:
                    table[val] = name
        except OSError:
            pass
    return table


KEY_NAMES = load_key_names()


def key_name(code: int) -> str:
    return KEY_NAMES.get(code, f"KEY_{code}")


# ---------------------------------------------------------------------------
# Estruturas de Dados
# ---------------------------------------------------------------------------
@dataclass
class InputDeviceInfo:
    path: str
    event_num: int
    name: str
    phys: str
    bustype: int
    vendor: int
    product: int
    version: int
    by_path: Optional[str]
    by_id: Optional[str]
    has_full_alpha: bool
    is_internal_score: int


@dataclass
class KeySpec:
    code: int
    label: str
    optional: bool = False


@dataclass
class KeyEventRecord:
    keycode: int
    key_symbol: str
    scancode: Optional[int]
    press_offset_ms: float
    release_offset_ms: Optional[float]
    hold_ms: Optional[float]
    syn_frame: int
    same_syn_as_first: bool


@dataclass
class TrialRecord:
    trial_index: int
    first_timestamp_s: float
    events: List[KeyEventRecord]
    chatter_codes: List[int] = field(default_factory=list)


@dataclass
class KeyTestResult:
    expected_code: int
    expected_symbol: str
    label: str
    block_name: str
    optional: bool
    status: str  # OK | SHORT_MULTI | SHORT_INTERMITTENT | WRONG_KEY | CHATTER | NO_SIGNAL
    trials: List[TrialRecord]
    observed_codes: List[int]
    observed_symbols: List[str]
    anomaly_rate: Optional[str] = None
    delta_t_stats_ms: Optional[Dict[str, float]] = None
    same_syn_ratio: Optional[float] = None
    consistent_order: Optional[bool] = None
    order_summary: Optional[str] = None


# ---------------------------------------------------------------------------
# Descoberta e Pontuação de Dispositivos /dev/input/eventX
# ---------------------------------------------------------------------------
def _test_bit(bitmask: bytes, bit: int) -> bool:
    byte_idx = bit // 8
    if byte_idx >= len(bitmask):
        return False
    return bool(bitmask[byte_idx] & (1 << (bit % 8)))


def _resolve_symlinks(target_dev: str) -> Tuple[Optional[str], Optional[str]]:
    real_target = os.path.realpath(target_dev)
    by_path = None
    by_id = None
    for link in sorted(glob.glob("/dev/input/by-path/*")):
        if os.path.realpath(link) == real_target:
            by_path = link
            break
    for link in sorted(glob.glob("/dev/input/by-id/*")):
        if os.path.realpath(link) == real_target:
            by_id = link
            break
    return by_path, by_id


def discover_keyboards() -> List[InputDeviceInfo]:
    devices: List[InputDeviceInfo] = []
    alpha_probe = [16, 17, 18, 30, 31, 32, 34, 35, 48, 49, 57, 28]  # Q,W,E,A,S,D,G,H,B,N,SPACE,ENTER

    for dev_path in sorted(
        glob.glob("/dev/input/event*"),
        key=lambda p: int(re.sub(r"\D", "", p) or "0"),
    ):
        m = re.search(r"event(\d+)$", dev_path)
        ev_num = int(m.group(1)) if m else -1
        try:
            fd = os.open(dev_path, os.O_RDONLY | os.O_NONBLOCK)
        except OSError:
            continue

        try:
            raw_name = bytearray(256)
            try:
                fcntl.ioctl(fd, EVIOCGNAME_256, raw_name)
                name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            except OSError:
                name = "Unknown"

            raw_phys = bytearray(256)
            try:
                fcntl.ioctl(fd, EVIOCGPHYS_256, raw_phys)
                phys = raw_phys.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            except OSError:
                phys = ""

            raw_id = bytearray(8)
            try:
                fcntl.ioctl(fd, EVIOCGID, raw_id)
                bustype, vendor, product, version = struct.unpack("HHHH", raw_id)
            except OSError:
                bustype = vendor = product = version = 0

            ev_bits = bytearray(4)
            fcntl.ioctl(fd, EVIOCGBIT(0, 4), ev_bits)
            if not _test_bit(ev_bits, EV_KEY):
                continue

            key_bits = bytearray(96)
            fcntl.ioctl(fd, EVIOCGBIT(EV_KEY, 96), key_bits)
            has_full_alpha = all(_test_bit(key_bits, c) for c in alpha_probe)
            if not has_full_alpha:
                continue

            by_path, by_id = _resolve_symlinks(dev_path)

            # Pontuação para identificar o teclado físico interno do notebook
            score = 50
            low_name = name.lower()
            low_phys = phys.lower()
            if "at translated set 2 keyboard" in low_name:
                score += 100
            if "isa0060/serio" in low_phys or "i8042" in low_phys:
                score += 80
            if bustype == 0x11:  # BUS_I8042
                score += 70
            elif bustype == 0x18:  # BUS_I2C (comum em notebooks modernos)
                score += 45
            if "usb" in low_phys or bustype == 0x03:
                score -= 25
            if "virtual" in low_name or "uinput" in low_phys or bustype == 0x06:
                score -= 90
            if any(bad in low_name for bad in ("wmi", "hotkey", "video", "power", "consumer", "system control")):
                score -= 60

            devices.append(
                InputDeviceInfo(
                    path=dev_path,
                    event_num=ev_num,
                    name=name,
                    phys=phys,
                    bustype=bustype,
                    vendor=vendor,
                    product=product,
                    version=version,
                    by_path=by_path,
                    by_id=by_id,
                    has_full_alpha=has_full_alpha,
                    is_internal_score=score,
                )
            )
        except OSError:
            pass
        finally:
            os.close(fd)

    devices.sort(key=lambda d: (-d.is_internal_score, d.event_num))
    return devices


def detect_device_by_keypress(candidates: List[InputDeviceInfo], timeout_s: float = 8.0) -> Optional[InputDeviceInfo]:
    fds: Dict[int, InputDeviceInfo] = {}
    try:
        for dev in candidates:
            try:
                fd = os.open(dev.path, os.O_RDONLY | os.O_NONBLOCK)
                # Drena buffer inicial
                while True:
                    try:
                        if not os.read(fd, 4096):
                            break
                    except BlockingIOError:
                        break
                fds[fd] = dev
            except OSError:
                continue

        if not fds:
            return None

        time.sleep(0.25)
        for fd in list(fds.keys()):
            while True:
                try:
                    os.read(fd, 4096)
                except BlockingIOError:
                    break

        print(f"\n👉 Pressione a tecla [A] ou [SHIFT] no teclado do notebook (aguardando {timeout_s:.0f}s)...")
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            rlist, _, _ = select.select(list(fds.keys()), [], [], min(0.2, rem))
            for fd in rlist:
                try:
                    data = os.read(fd, EVENT_SIZE * 32)
                except BlockingIOError:
                    continue
                for offset in range(0, len(data) - EVENT_SIZE + 1, EVENT_SIZE):
                    _, _, ev_type, ev_code, ev_val = struct.unpack_from(EVENT_FORMAT, data, offset)
                    if ev_type == EV_KEY and ev_val == KEY_PRESS and ev_code != 28:  # ignora eventual ENTER residual
                        chosen = fds[fd]
                        print(f"   ✅ Detectado evento ({key_name(ev_code)}) em {chosen.path} ({chosen.name})")
                        return chosen
        return None
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Definição dos Blocos de Teste (ABNT2 e US)
# ---------------------------------------------------------------------------
def build_test_blocks(layout: str, include_numpad: bool) -> List[Tuple[str, int, List[KeySpec]]]:
    """
    Retorna lista de (nome_do_bloco, grab_timeout_segundos, teclas).
    Cada bloco possui timeout estrito <= 60s para cumprir a Regra de Segurança.
    """
    is_abnt2 = layout.upper() == "ABNT2"

    block1 = (
        "Bloco 1/4 — Função e Topo",
        45,
        [
            KeySpec(1, "ESC"),
            KeySpec(59, "F1"),
            KeySpec(60, "F2"),
            KeySpec(61, "F3"),
            KeySpec(62, "F4"),
            KeySpec(63, "F5"),
            KeySpec(64, "F6"),
            KeySpec(65, "F7"),
            KeySpec(66, "F8"),
            KeySpec(67, "F9"),
            KeySpec(68, "F10"),
            KeySpec(87, "F11"),
            KeySpec(88, "F12"),
            KeySpec(99, "PrtSc / SysRq", optional=True),
            KeySpec(110, "Insert", optional=True),
            KeySpec(111, "Delete"),
        ],
    )

    block2 = (
        "Bloco 2/4 — Linha Numérica e QWERTY",
        60,
        [
            KeySpec(41, "' / \" (acima do Tab)" if is_abnt2 else "` / ~ (acima do Tab)"),
            KeySpec(2, "1"),
            KeySpec(3, "2"),
            KeySpec(4, "3"),
            KeySpec(5, "4"),
            KeySpec(6, "5"),
            KeySpec(7, "6"),
            KeySpec(8, "7"),
            KeySpec(9, "8"),
            KeySpec(10, "9"),
            KeySpec(11, "0"),
            KeySpec(12, "- / _"),
            KeySpec(13, "= / +"),
            KeySpec(14, "Backspace"),
            KeySpec(15, "Tab"),
            KeySpec(16, "Q"),
            KeySpec(17, "W"),
            KeySpec(18, "E"),
            KeySpec(19, "R"),
            KeySpec(20, "T"),
            KeySpec(21, "Y"),
            KeySpec(22, "U"),
            KeySpec(23, "I"),
            KeySpec(24, "O"),
            KeySpec(25, "P"),
            KeySpec(26, "´ / ` (à direita do P)" if is_abnt2 else "[ / {"),
            KeySpec(27, "[ / { (à direita do ´)" if is_abnt2 else "] / }"),
        ],
    )

    asdf_zxcv: List[KeySpec] = [
        KeySpec(58, "Caps Lock"),
        KeySpec(30, "A"),
        KeySpec(31, "S"),
        KeySpec(32, "D"),
        KeySpec(33, "F"),
        KeySpec(34, "G"),
        KeySpec(35, "H"),
        KeySpec(36, "J"),
        KeySpec(37, "K"),
        KeySpec(38, "L"),
        KeySpec(39, "Ç" if is_abnt2 else "; / :"),
        KeySpec(40, "~ / ^" if is_abnt2 else "' / \""),
        KeySpec(43, "] / } (ao lado do Enter)" if is_abnt2 else "\\ / |"),
        KeySpec(28, "Enter"),
        KeySpec(42, "Shift Esquerdo"),
    ]
    if is_abnt2:
        asdf_zxcv.append(KeySpec(86, "\\ / | (entre Shift Esq e Z)", optional=True))
    asdf_zxcv.extend(
        [
            KeySpec(44, "Z"),
            KeySpec(45, "X"),
            KeySpec(46, "C"),
            KeySpec(47, "V"),
            KeySpec(48, "B"),
            KeySpec(49, "N"),
            KeySpec(50, "M"),
            KeySpec(51, ", / <"),
            KeySpec(52, ". / >"),
            KeySpec(53, "; / :" if is_abnt2 else "/ / ?"),
        ]
    )
    if is_abnt2:
        asdf_zxcv.append(KeySpec(89, "/ / ? (ao lado do Shift Dir)", optional=True))
    asdf_zxcv.append(KeySpec(54, "Shift Direito"))

    block3 = ("Bloco 3/4 — Fileiras ASDF e ZXCV (inclui pares G/B e H/N)", 60, asdf_zxcv)

    block4 = (
        "Bloco 4/4 — Modificadores, Espaço e Navegação (inclui Espaço/F5)",
        55,
        [
            KeySpec(29, "Ctrl Esquerdo"),
            KeySpec(125, "Super / Windows"),
            KeySpec(56, "Alt Esquerdo"),
            KeySpec(57, "Barra de Espaço"),
            KeySpec(100, "AltGr (Alt Direito)"),
            KeySpec(97, "Ctrl Direito", optional=True),
            KeySpec(103, "Seta Cima (↑)"),
            KeySpec(108, "Seta Baixo (↓)"),
            KeySpec(105, "Seta Esquerda (←)"),
            KeySpec(106, "Seta Direita (→)"),
            KeySpec(102, "Home", optional=True),
            KeySpec(107, "End", optional=True),
            KeySpec(104, "Page Up", optional=True),
            KeySpec(109, "Page Down", optional=True),
        ],
    )

    blocks = [block1, block2, block3, block4]

    if include_numpad:
        blocks = [
            (b[0].replace("/4", "/5"), b[1], b[2]) for b in blocks
        ]
        blocks.append(
            (
                "Bloco 5/5 — Teclado Numérico (Numpad)",
                55,
                [
                    KeySpec(69, "Num Lock"),
                    KeySpec(98, "Numpad /"),
                    KeySpec(55, "Numpad *"),
                    KeySpec(74, "Numpad -"),
                    KeySpec(71, "Numpad 7"),
                    KeySpec(72, "Numpad 8"),
                    KeySpec(73, "Numpad 9"),
                    KeySpec(78, "Numpad +"),
                    KeySpec(75, "Numpad 4"),
                    KeySpec(76, "Numpad 5"),
                    KeySpec(77, "Numpad 6"),
                    KeySpec(121, "Numpad . (ABNT2)", optional=True),
                    KeySpec(79, "Numpad 1"),
                    KeySpec(80, "Numpad 2"),
                    KeySpec(81, "Numpad 3"),
                    KeySpec(96, "Numpad Enter"),
                    KeySpec(82, "Numpad 0"),
                    KeySpec(83, "Numpad , / Del"),
                ],
            )
        )

    return blocks


# ---------------------------------------------------------------------------
# Controle Seguro de EVIOCGRAB + Watchdog de Kernel (SIGALRM) + Terminal
# ---------------------------------------------------------------------------
class GrabSafetyTimeout(Exception):
    """Disparada pelo SIGALRM caso o tempo máximo de grab do bloco expire."""


class EmergencyEscapeAbort(Exception):
    """Disparada quando o usuário aperta ESC 3x rápidas para abortar com segurança."""


def wait_until_all_keys_released(fd: int, max_wait_s: float = 2.0) -> None:
    """
    Aguarda todas as teclas físicas ficarem soltas (bitmap EVIOCGKEY zerado)
    antes de ativar/desativar EVIOCGRAB, prevenindo tecla presa/repetindo no X11.
    """
    deadline = time.monotonic() + max_wait_s
    buf = bytearray(96)
    while time.monotonic() < deadline:
        try:
            fcntl.ioctl(fd, EVIOCGKEY(96), buf)
            if not any(buf):
                break
        except OSError:
            break
        time.sleep(0.015)
    time.sleep(0.06)
    # Drena eventos pendentes
    while True:
        try:
            if not os.read(fd, 4096):
                break
        except BlockingIOError:
            break


class SafeEvdevGrab:
    """
    Context manager de captura exclusiva com timeout estrito no kernel via SIGALRM.
    Garante liberação imediata do teclado em qualquer saída normal, exceção ou sinal.
    """

    def __init__(self, fd: int, enabled: bool, timeout_seconds: int):
        self.fd = fd
        self.enabled = enabled
        self.timeout_seconds = max(10, min(60, int(timeout_seconds)))
        self.grabbed = False
        self._prev_alrm = None

    def _on_alarm(self, signum, frame):
        self.release()
        raise GrabSafetyTimeout(
            f"Timeout automático de segurança ({self.timeout_seconds}s) atingido! Teclado liberado imediatamente."
        )

    def __enter__(self):
        wait_until_all_keys_released(self.fd)
        if self.enabled:
            self._prev_alrm = signal.getsignal(signal.SIGALRM)
            signal.signal(signal.SIGALRM, self._on_alarm)
            signal.alarm(self.timeout_seconds)
            fcntl.ioctl(self.fd, EVIOCGRAB, 1)
            self.grabbed = True
        return self

    def renew(self, seconds: Optional[int] = None) -> None:
        """Renova o watchdog de segurança (sempre limitado a <= 60s)."""
        if self.enabled and self.grabbed:
            sec = max(10, min(60, int(seconds or self.timeout_seconds)))
            signal.alarm(sec)

    def release(self) -> None:
        if self.enabled:
            signal.alarm(0)
        if self.grabbed:
            try:
                wait_until_all_keys_released(self.fd, max_wait_s=0.35)
                fcntl.ioctl(self.fd, EVIOCGRAB, 0)
            except OSError:
                pass
            self.grabbed = False
        if self._prev_alrm is not None:
            signal.signal(signal.SIGALRM, self._prev_alrm)
            self._prev_alrm = None

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()
        return False


class TerminalNoEcho:
    """Desativa echo no terminal durante a leitura para evitar poluição visual."""

    def __init__(self):
        self.fd: Optional[int] = None
        self.old_attrs = None

    def __enter__(self):
        if sys.stdin.isatty():
            self.fd = sys.stdin.fileno()
            self.old_attrs = termios.tcgetattr(self.fd)
            new_attrs = termios.tcgetattr(self.fd)
            new_attrs[3] &= ~(termios.ECHO | termios.ICANON)
            termios.tcsetattr(self.fd, termios.TCSADRAIN, new_attrs)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.fd is not None and self.old_attrs is not None:
            try:
                termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old_attrs)
                termios.tcflush(self.fd, termios.TCIFLUSH)
            except termios.error:
                pass
        return False


# ---------------------------------------------------------------------------
# Captura de 1 Gesto Físico (Toque + Soltura + Janela de Coalescência)
# ---------------------------------------------------------------------------
def capture_single_gesture(
    fd: int,
    wait_timeout_s: float = 4.5,
    coalesce_after_press_s: float = 0.14,
    settle_after_release_s: float = 0.08,
    esc_history: Optional[List[float]] = None,
    allow_triple_esc: bool = True,
) -> Optional[TrialRecord]:
    """
    Aguarda o usuário pressionar e soltar uma tecla física.
    Retorna None se nenhuma tecla for pressionada dentro de wait_timeout_s.
    """
    # Drena ruído anterior
    while True:
        try:
            if not os.read(fd, 4096):
                break
        except BlockingIOError:
            break

    start_wait = time.monotonic()
    first_ev_ts: Optional[float] = None
    first_mono: Optional[float] = None
    last_activity_mono: Optional[float] = None

    pending_scancode: Optional[int] = None
    syn_frame = 0
    active_keys: Dict[int, int] = {}  # keycode -> index in records
    records: List[KeyEventRecord] = []
    chatter_codes: List[int] = []
    last_release_ts_by_code: Dict[int, float] = {}

    last_countdown_print = -1

    while True:
        now_mono = time.monotonic()

        if first_mono is None:
            elapsed = now_mono - start_wait
            remaining = wait_timeout_s - elapsed
            if remaining <= 0:
                sys.stdout.write("\r" + " " * 76 + "\r")
                sys.stdout.flush()
                return None
            rem_int = int(remaining) + 1
            if rem_int != last_countdown_print:
                last_countdown_print = rem_int
                sys.stdout.write(f"   ⏳ Aguardando toque... ({rem_int}s para pular se morta/ausente) \r")
                sys.stdout.flush()
            poll_wait = min(0.1, remaining)
        else:
            # Já iniciou o gesto: aguarda soltar todas as teclas + janela de estabilização
            since_first = now_mono - first_mono
            since_last = now_mono - (last_activity_mono or now_mono)
            if not active_keys and since_first >= coalesce_after_press_s and since_last >= settle_after_release_s:
                break
            if since_first >= 2.5:  # limite caso o usuário segure a tecla por muito tempo
                break
            poll_wait = 0.02

        rlist, _, _ = select.select([fd], [], [], poll_wait)
        if not rlist:
            continue

        try:
            raw = os.read(fd, EVENT_SIZE * 64)
        except BlockingIOError:
            continue

        for offset in range(0, len(raw) - EVENT_SIZE + 1, EVENT_SIZE):
            tv_sec, tv_usec, ev_type, ev_code, ev_val = struct.unpack_from(EVENT_FORMAT, raw, offset)
            ev_ts = tv_sec + tv_usec * 1e-6

            if ev_type == EV_MSC and ev_code == MSC_SCAN:
                # Ajusta para unsigned 32-bit para exibição limpa em hexadecimal
                pending_scancode = ev_val & 0xFFFFFFFF
                continue

            if ev_type == EV_SYN and ev_code == SYN_REPORT:
                if first_ev_ts is not None:
                    syn_frame += 1
                pending_scancode = None
                continue

            if ev_type != EV_KEY:
                continue

            if ev_val == KEY_PRESS:
                last_activity_mono = time.monotonic()

                # Checagem de emergência: 3x ESC em < 1.6s
                if ev_code == 1 and esc_history is not None:
                    esc_history.append(last_activity_mono)
                    del esc_history[:-4]
                    recent = [t for t in esc_history if last_activity_mono - t <= 1.6]
                    threshold = 3 if allow_triple_esc else 4
                    if len(recent) >= threshold:
                        raise EmergencyEscapeAbort("Saída de emergência acionada (3x ESC).")

                if first_ev_ts is None:
                    first_ev_ts = ev_ts
                    first_mono = last_activity_mono
                    syn_frame = 0
                    sys.stdout.write("\r" + " " * 76 + "\r")
                    sys.stdout.flush()

                # Verifica chatter (repique rápido < 35 ms após soltar a mesma tecla)
                if ev_code in last_release_ts_by_code:
                    bounce_gap_ms = (ev_ts - last_release_ts_by_code[ev_code]) * 1000.0
                    if 0.0 <= bounce_gap_ms <= 35.0 and ev_code not in chatter_codes:
                        chatter_codes.append(ev_code)

                press_offset_ms = max(0.0, (ev_ts - first_ev_ts) * 1000.0)
                rec = KeyEventRecord(
                    keycode=ev_code,
                    key_symbol=key_name(ev_code),
                    scancode=pending_scancode,
                    press_offset_ms=round(press_offset_ms, 3),
                    release_offset_ms=None,
                    hold_ms=None,
                    syn_frame=syn_frame,
                    same_syn_as_first=(syn_frame == 0),
                )
                pending_scancode = None
                active_keys[ev_code] = len(records)
                records.append(rec)

            elif ev_val == KEY_RELEASE:
                if first_ev_ts is None:
                    # Soltura residual de tecla pressionada antes do prompt; ignora
                    pending_scancode = None
                    continue
                last_activity_mono = time.monotonic()
                last_release_ts_by_code[ev_code] = ev_ts
                idx = active_keys.pop(ev_code, None)
                if idx is not None:
                    rel_ms = max(0.0, (ev_ts - first_ev_ts) * 1000.0)
                    records[idx].release_offset_ms = round(rel_ms, 3)
                    records[idx].hold_ms = round(max(0.0, rel_ms - records[idx].press_offset_ms), 3)
                pending_scancode = None

    if first_ev_ts is None or not records:
        return None

    return TrialRecord(
        trial_index=1,
        first_timestamp_s=round(first_ev_ts, 6),
        events=records,
        chatter_codes=chatter_codes,
    )


# ---------------------------------------------------------------------------
# Classificação e Estatísticas de Cada Tecla Testada
# ---------------------------------------------------------------------------
def evaluate_key_trials(spec: KeySpec, block_name: str, trials: List[TrialRecord]) -> KeyTestResult:
    if not trials:
        return KeyTestResult(
            expected_code=spec.code,
            expected_symbol=key_name(spec.code),
            label=spec.label,
            block_name=block_name,
            optional=spec.optional,
            status="NO_SIGNAL",
            trials=[],
            observed_codes=[],
            observed_symbols=[],
        )

    short_trials: List[TrialRecord] = []
    chatter_trials: List[TrialRecord] = []
    clean_ok_trials: List[TrialRecord] = []
    all_distinct_codes: List[int] = []

    multi_trial_deltas: List[float] = []
    same_syn_flags: List[bool] = []
    trial_orders: List[Tuple[int, ...]] = []

    for tr in trials:
        seen_in_trial: List[int] = []
        for ev in tr.events:
            if ev.keycode not in all_distinct_codes:
                all_distinct_codes.append(ev.keycode)
            if ev.keycode not in seen_in_trial:
                seen_in_trial.append(ev.keycode)

        is_multi = len(seen_in_trial) >= 2
        is_chatter = bool(tr.chatter_codes) or (len(seen_in_trial) == 1 and len(tr.events) > 1)

        if is_multi:
            short_trials.append(tr)
            trial_orders.append(tuple(seen_in_trial))
            first_ev = tr.events[0]
            second_ev = next((e for e in tr.events if e.keycode != first_ev.keycode), None)
            if second_ev is not None:
                multi_trial_deltas.append(round(second_ev.press_offset_ms - first_ev.press_offset_ms, 3))
                same_syn_flags.append(second_ev.syn_frame == first_ev.syn_frame)
        elif is_chatter:
            chatter_trials.append(tr)
        elif seen_in_trial == [spec.code]:
            clean_ok_trials.append(tr)

    n_total = len(trials)
    anomaly_rate: Optional[str] = None

    if len(short_trials) >= 2 or (len(short_trials) == 1 and n_total == 1):
        status = "SHORT_MULTI"
        anomaly_rate = f"{len(short_trials)}/{n_total}"
        short_codes: List[int] = []
        for tr in short_trials:
            for ev in tr.events:
                if ev.keycode not in short_codes:
                    short_codes.append(ev.keycode)
        distinct_codes_ordered = short_codes
    elif len(short_trials) == 1 and n_total >= 2:
        status = "SHORT_INTERMITTENT"
        anomaly_rate = f"1/{n_total}"
        short_codes = []
        for tr in short_trials:
            for ev in tr.events:
                if ev.keycode not in short_codes:
                    short_codes.append(ev.keycode)
        distinct_codes_ordered = short_codes
    elif (len(clean_ok_trials) == 1 and n_total == 1) or (len(clean_ok_trials) >= 2):
        # Recupera automaticamente caso o 1º toque tenha sido esbarrão acidental em outra tecla
        status = "OK"
        distinct_codes_ordered = [spec.code]
    elif chatter_trials:
        status = "CHATTER"
        anomaly_rate = f"{len(chatter_trials)}/{n_total}"
        distinct_codes_ordered = all_distinct_codes
    else:
        status = "WRONG_KEY"
        anomaly_rate = f"{n_total - len(clean_ok_trials)}/{n_total}"
        distinct_codes_ordered = all_distinct_codes

    observed_symbols = [key_name(c) for c in distinct_codes_ordered]

    delta_stats = None
    same_syn_ratio = None
    consistent_order = None
    order_summary = None

    if multi_trial_deltas:
        delta_stats = {
            "min_ms": round(min(multi_trial_deltas), 3),
            "mean_ms": round(statistics.mean(multi_trial_deltas), 3),
            "max_ms": round(max(multi_trial_deltas), 3),
            "samples": len(multi_trial_deltas),
        }
        same_syn_ratio = round(sum(1 for f in same_syn_flags if f) / len(same_syn_flags), 2)
        unique_orders = list(dict.fromkeys(trial_orders))
        consistent_order = len(unique_orders) == 1
        formatted_orders = [" -> ".join(key_name(c) for c in o) for o in unique_orders]
        order_summary = " | ".join(formatted_orders)

    return KeyTestResult(
        expected_code=spec.code,
        expected_symbol=key_name(spec.code),
        label=spec.label,
        block_name=block_name,
        optional=spec.optional,
        status=status,
        trials=trials,
        observed_codes=distinct_codes_ordered,
        observed_symbols=observed_symbols,
        anomaly_rate=anomaly_rate,
        delta_t_stats_ms=delta_stats,
        same_syn_ratio=same_syn_ratio,
        consistent_order=consistent_order,
        order_summary=order_summary,
    )


# ---------------------------------------------------------------------------
# Geração do Relatório Completo (JSON + Markdown + Resumo para Chat)
# ---------------------------------------------------------------------------
def build_short_clusters(results: List[KeyTestResult]) -> List[List[str]]:
    adj: Dict[str, set] = {}
    for r in results:
        if r.status == "SHORT_MULTI" and len(r.observed_symbols) >= 2:
            syms = r.observed_symbols
            for s in syms:
                adj.setdefault(s, set()).update(x for x in syms if x != s)
    visited = set()
    clusters: List[List[str]] = []
    for node in sorted(adj.keys()):
        if node in visited:
            continue
        comp = []
        queue = [node]
        visited.add(node)
        while queue:
            cur = queue.pop(0)
            comp.append(cur)
            for nxt in sorted(adj.get(cur, ())):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        clusters.append(comp)
    return clusters


def generate_reports(
    device: InputDeviceInfo,
    layout: str,
    include_numpad: bool,
    grab_used: bool,
    results: List[KeyTestResult],
    out_dir: Path,
) -> Tuple[Path, Path, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_iso = dt.datetime.now().isoformat(timespec="seconds")

    counts = {
        "total_prompted": len(results),
        "OK": sum(1 for r in results if r.status == "OK"),
        "SHORT_MULTI": sum(1 for r in results if r.status == "SHORT_MULTI"),
        "SHORT_INTERMITTENT": sum(1 for r in results if r.status == "SHORT_INTERMITTENT"),
        "CHATTER": sum(1 for r in results if r.status == "CHATTER"),
        "WRONG_KEY": sum(1 for r in results if r.status == "WRONG_KEY"),
        "NO_SIGNAL": sum(1 for r in results if r.status == "NO_SIGNAL"),
    }
    clusters = build_short_clusters(results)

    payload = {
        "generated_at": ts_iso,
        "layout": layout,
        "include_numpad": include_numpad,
        "grab_used": grab_used,
        "device": asdict(device),
        "summary_counts": counts,
        "short_clusters": clusters,
        "results": [asdict(r) for r in results],
    }

    json_path = out_dir / "diagnostico_teclado.json"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    # Relatório Markdown detalhado
    lines: List[str] = [
        "# Relatório de Diagnóstico de Baixo Nível do Teclado (`evdev`)",
        "",
        f"- **Data/Hora:** `{ts_iso}`",
        f"- **Dispositivo:** `{device.path}` — **{device.name}**",
        f"- **Caminho Físico (`phys`):** `{device.phys}`",
        f"- **Link Persistente (`by-path`):** `{device.by_path or 'N/A'}`",
        f"- **ID Hardware:** `bus=0x{device.bustype:04x} vendor=0x{device.vendor:04x} product=0x{device.product:04x} version=0x{device.version:04x}`",
        f"- **Layout Testado:** `{layout}` (Numpad: `{'Sim' if include_numpad else 'Não'}`)",
        "",
        "## 1. Resumo Geral",
        "",
        f"- **Total de teclas avaliadas:** {counts['total_prompted']}",
        f"- **Funcionamento normal (`OK`):** {counts['OK']}",
        f"- **Curto confirmado na matriz (`SHORT_MULTI`):** {counts['SHORT_MULTI']}",
        f"- **Curto intermitente / esbarrão único (`SHORT_INTERMITTENT`):** {counts['SHORT_INTERMITTENT']}",
        f"- **Repique elétrico / bounce (`CHATTER`):** {counts['CHATTER']}",
        f"- **Keycode divergente (`WRONG_KEY`):** {counts['WRONG_KEY']}",
        f"- **Sem sinal / mortas ou ausentes (`NO_SIGNAL`):** {counts['NO_SIGNAL']}",
        "",
    ]

    if clusters:
        lines.append("## 2. Pares / Grupos Elétricos em Curto Identificados")
        lines.append("")
        for idx, cl in enumerate(clusters, 1):
            lines.append(f"{idx}. **{' ↔ '.join(f'`{c}`' for c in cl)}**")
        lines.append("")

    shorts = [r for r in results if r.status in ("SHORT_MULTI", "SHORT_INTERMITTENT")]
    lines.append("## 3. Mapa Detalhado de Curtos (Disparo Simultâneo)")
    lines.append("")
    if shorts:
        lines.append(
            "| Tecla Física | Esperado | Taxa | Disparos Capturados (Keycode / Scancode) | Δt mín / méd / máx (ms) | Mesmo `SYN_REPORT` | Ordem de Chegada |"
        )
        lines.append("|---|---|---|---|---|---|---|")
        for r in shorts:
            sc_map: Dict[int, str] = {}
            for tr in r.trials:
                for ev in tr.events:
                    if ev.keycode not in sc_map and ev.scancode is not None:
                        sc_map[ev.keycode] = f"0x{ev.scancode:02x}"
            ev_desc = ", ".join(
                f"`{key_name(c)}` ({c}, scan={sc_map.get(c, '?')})" for c in r.observed_codes
            )
            if r.delta_t_stats_ms:
                st = r.delta_t_stats_ms
                dt_str = f"`{st['min_ms']:.3f}` / `{st['mean_ms']:.3f}` / `{st['max_ms']:.3f}`"
            else:
                dt_str = "N/A"
            syn_str = f"{int((r.same_syn_ratio or 0) * 100)}%"
            ord_str = f"`{r.order_summary}` ({'fixa' if r.consistent_order else 'variável'})"
            lines.append(
                f"| **{r.label}** | `{r.expected_symbol}` ({r.expected_code}) | `{r.anomaly_rate or '1/1'}` | {ev_desc} | {dt_str} | {syn_str} | {ord_str} |"
            )
    else:
        lines.append("_Nenhum disparo múltiplo simultâneo detectado nesta execução._")
    lines.append("")

    anomalies = [r for r in results if r.status in ("CHATTER", "WRONG_KEY", "NO_SIGNAL")]
    lines.append("## 4. Outras Ocorrências (Bounce / Divergentes / Sem Sinal)")
    lines.append("")
    if anomalies:
        lines.append("| Tecla Física | Esperado | Status | Observado |")
        lines.append("|---|---|---|---|")
        for r in anomalies:
            obs = ", ".join(f"`{s}` ({c})" for c, s in zip(r.observed_codes, r.observed_symbols)) or "—"
            opt_tag = " _(opcional no layout)_" if r.optional else ""
            lines.append(f"| **{r.label}**{opt_tag} | `{r.expected_symbol}` ({r.expected_code}) | `{r.status}` | {obs} |")
    else:
        lines.append("_Nenhuma anomalia adicional registrada._")
    lines.append("")

    ok_keys = [f"{r.label} (`{r.expected_symbol}`)" for r in results if r.status == "OK"]
    lines.append("## 5. Teclas Saudáveis (`OK`)")
    lines.append("")
    lines.append(", ".join(ok_keys) if ok_keys else "_Nenhuma._")
    lines.append("")

    md_path = out_dir / "RELATORIO_DIAGNOSTICO.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")

    # Devolve a posse dos arquivos gerados ao usuário normal quando executado via sudo
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid and os.geteuid() == 0:
        try:
            uid, gid = int(sudo_uid), int(sudo_gid)
            for p in (out_dir, json_path, md_path):
                os.chown(p, uid, gid)
        except (ValueError, OSError):
            pass

    # Resumo enxuto para colar direto no chat com o mouse
    compact_lines = [
        "=== RESUMO DIAGNOSTICO EVDEV ===",
        f"DEV: {device.path} | {device.name} | phys={device.phys} | by_path={device.by_path}",
        f"ID: bus=0x{device.bustype:04x} vendor=0x{device.vendor:04x} product=0x{device.product:04x} | layout={layout}",
        f"COUNTS: OK={counts['OK']} SHORT={counts['SHORT_MULTI']} INTERM={counts['SHORT_INTERMITTENT']} CHATTER={counts['CHATTER']} WRONG={counts['WRONG_KEY']} NOSIGNAL={counts['NO_SIGNAL']}",
        f"CLUSTERS: {clusters}",
    ]
    for r in shorts:
        sc_map = {}
        for tr in r.trials:
            for ev in tr.events:
                if ev.keycode not in sc_map and ev.scancode is not None:
                    sc_map[ev.keycode] = f"0x{ev.scancode:02x}"
        codes_str = "+".join(f"{key_name(c)}({c},sc={sc_map.get(c,'?')})" for c in r.observed_codes)
        st = r.delta_t_stats_ms or {}
        compact_lines.append(
            f"{r.status}({r.anomaly_rate}) [{r.label} / {r.expected_symbol}({r.expected_code})]: -> {codes_str} | "
            f"dt_ms={st.get('min_ms')}/{st.get('mean_ms')}/{st.get('max_ms')} | "
            f"same_syn={r.same_syn_ratio} | order={r.order_summary} (consistent={r.consistent_order})"
        )
    for r in anomalies:
        if r.status == "NO_SIGNAL" and r.optional:
            continue
        compact_lines.append(
            f"{r.status} [{r.label} / {r.expected_symbol}({r.expected_code})]: obs={r.observed_symbols}"
        )
    compact_lines.append("=== FIM RESUMO ===")

    return json_path, md_path, "\n".join(compact_lines)


# ---------------------------------------------------------------------------
# Fluxo Interativo Principal (Evita exigir digitação das teclas G, B, H, N ou Espaço!)
# ---------------------------------------------------------------------------
def prompt_digit(prompt_text: str, default: str = "1", valid: Tuple[str, ...] = ("0", "1", "2", "3", "4", "5")) -> str:
    """Lê apenas dígitos simples + ENTER (não exige usar G, B, H, N nem Barra de Espaço)."""
    try:
        raw = input(prompt_text).strip()
    except EOFError:
        return default
    if not raw:
        return default
    for ch in raw:
        if ch in valid:
            return ch
    return default


def run_interactive_diagnostic(args: argparse.Namespace) -> int:
    print("=" * 74)
    print(" 🔧 ETAPA 1 — DIAGNÓSTICO DE MATRIZ DE TECLADO FÍSICO (LINUX EVDEV)")
    print("=" * 74)

    if os.geteuid() != 0 and not args.device:
        readable = any(os.access(p, os.R_OK) for p in glob.glob("/dev/input/event*"))
        if not readable:
            print("\n❌ Sem permissão de leitura em /dev/input/event*.")
            print("   Execute com sudo:")
            print(f"   sudo python3 {Path(__file__).name}\n")
            return 1

    # 1. Descoberta do teclado físico
    if args.device:
        by_path, by_id = _resolve_symlinks(args.device)
        chosen_dev = InputDeviceInfo(
            path=args.device,
            event_num=0,
            name="Dispositivo especificado manualmente",
            phys="",
            bustype=0,
            vendor=0,
            product=0,
            version=0,
            by_path=by_path,
            by_id=by_id,
            has_full_alpha=True,
            is_internal_score=100,
        )
    else:
        candidates = discover_keyboards()
        if not candidates:
            print("\n❌ Nenhum teclado físico encontrado em /dev/input/event*.")
            return 1

        print("\nTeclados detectados no kernel (/dev/input/event*):")
        for idx, dev in enumerate(candidates, 1):
            tag = " ⭐ [RECOMENDADO - Teclado Interno]" if idx == 1 else ""
            print(f"  [{idx}] {dev.path:<18} | {dev.name}{tag}")
            print(f"      phys={dev.phys or 'N/A'} | by-path={dev.by_path or 'N/A'}")
        print("  [0] Detectar automaticamente ao tocar em uma tecla do notebook")

        valid_choices = tuple(["0"] + [str(i) for i in range(1, len(candidates) + 1)])
        choice = prompt_digit(
            "\nEscolha o dispositivo (pressione apenas [ENTER] para usar [1], ou digite [0]): ",
            default="1",
            valid=valid_choices,
        )
        if choice == "0":
            detected = detect_device_by_keypress(candidates)
            chosen_dev = detected or candidates[0]
        else:
            chosen_dev = candidates[int(choice) - 1]

    print(f"\n✅ Dispositivo selecionado: {chosen_dev.path} ({chosen_dev.name})")

    # 2. Configuração de layout usando apenas ENTER / 1 / 2 (sem precisar de letras com curto!)
    if args.layout:
        layout = args.layout.upper()
    else:
        l_choice = prompt_digit(
            "\nLayout físico do notebook: [1] ABNT2 (com Ç) [padrão=ENTER]  |  [2] US Internacional: ",
            default="1",
            valid=("1", "2"),
        )
        layout = "ABNT2" if l_choice == "1" else "US"

    if args.numpad is not None:
        include_numpad = args.numpad
    else:
        np_choice = prompt_digit(
            "Possui teclado numérico dedicado à direita (Numpad)? [1] Não [padrão=ENTER]  |  [2] Sim: ",
            default="1",
            valid=("1", "2"),
        )
        include_numpad = np_choice == "2"

    use_grab = not args.no_grab
    blocks = build_test_blocks(layout=layout, include_numpad=include_numpad)
    if args.block is not None:
        if 1 <= args.block <= len(blocks):
            blocks = [blocks[args.block - 1]]
        else:
            print(f"❌ Bloco inválido ({args.block}). Total de blocos: {len(blocks)}")
            return 1

    total_keys = sum(len(b[2]) for b in blocks)

    print("\n" + "-" * 74)
    print(" 🛡️  REGRAS DE SEGURANÇA ATIVAS:")
    if use_grab:
        print("  • Captura exclusiva (EVIOCGRAB) com teto estrito <= 60s contínuos")
        print("    imposto direto no kernel Linux (SIGALRM) + pausa automática aos 48s.")
        print("  • Teclado liberado automaticamente entre cada bloco e em qualquer erro.")
        print("  • Impede F5 de atualizar páginas e tecla Super de abrir o menu Cinnamon.")
        print("  • EMERGÊNCIA: pressione [ESC] 3 vezes rápidas para liberar e sair na hora.")
        print("  • Seu touchpad/mouse continua 100% livre o tempo todo.")
    else:
        print("  • Modo passivo (--no-grab): leitura somente-leitura sem bloquear o X11.")
    print("  • COMO TESTAR: dê 1 toque rápido e solte a tecla pedida.")
    print("    - Se a tecla estiver saudável, avança na hora.")
    print("    - Se detectar curto ou tecla divergente, pedirá mais 2 toques rápidos.")
    print("    - Se a tecla não existir ou estiver morta, apenas aguarde ~4s que ele pula.")
    print("-" * 74)

    fd = os.open(chosen_dev.path, os.O_RDONLY | os.O_NONBLOCK)
    all_results: List[KeyTestResult] = []
    out_dir = Path(args.output_dir)
    tested_counter = 0

    try:
        for b_idx, (block_name, block_timeout_s, specs) in enumerate(blocks, 1):
            pending_specs = list(specs)
            sub_part = 1
            abort_all = False

            while pending_specs and not abort_all:
                part_label = block_name if sub_part == 1 else f"{block_name} (continuação)"
                input(
                    f"\n▶ Pressione [ENTER] para iniciar {part_label} "
                    f"({len(pending_specs)} teclas restantes, timeout máx={block_timeout_s}s)..."
                )
                print(f"🔒 Captura ativa em {part_label}...\n")

                esc_history: List[float] = []
                grab_started_mono = time.monotonic()
                pause_for_safety_lease = False

                try:
                    # Teto rígido de kernel (block_timeout_s <= 60s, sem renovação infinita!)
                    with TerminalNoEcho(), SafeEvdevGrab(fd, enabled=use_grab, timeout_seconds=block_timeout_s):
                        while pending_specs:
                            # Se o grab contínuo chegar a (block_timeout_s - 10)s (~45-50s),
                            # libera preventivamente o teclado antes do SIGALRM estourar!
                            if use_grab and (time.monotonic() - grab_started_mono) >= max(30, block_timeout_s - 10):
                                pause_for_safety_lease = True
                                break

                            spec = pending_specs.pop(0)
                            tested_counter += 1

                            opt_hint = " (opcional)" if spec.optional else ""
                            print(
                                f"[{tested_counter:02d}/{total_keys:02d}] Toque APENAS em:  "
                                f"{spec.label}{opt_hint}  [{key_name(spec.code)}]"
                            )

                            first_trial = capture_single_gesture(
                                fd,
                                wait_timeout_s=args.key_timeout,
                                esc_history=esc_history,
                                allow_triple_esc=(spec.code != 1),
                            )

                            if first_trial is None:
                                res = evaluate_key_trials(spec, block_name, [])
                                all_results.append(res)
                                print("   ⏭️  Sem sinal (pulada por timeout).\n")
                                continue

                            trials = [first_trial]
                            distinct_first = list(dict.fromkeys(e.keycode for e in first_trial.events))
                            needs_confirmation = (
                                len(distinct_first) >= 2
                                or bool(first_trial.chatter_codes)
                                or distinct_first != [spec.code]
                            )

                            if needs_confirmation:
                                ev_preview = " + ".join(
                                    f"{e.key_symbol}(+{e.press_offset_ms:.2f}ms, scan={f'0x{e.scancode:02x}' if e.scancode is not None else '?'})"
                                    for e in first_trial.events
                                )
                                print(f"   ⚠️  Verificando ({ev_preview}) — confirme com mais 2 toques rápidos:")
                                for extra_idx in (2, 3):
                                    if use_grab and (time.monotonic() - grab_started_mono) >= max(32, block_timeout_s - 5):
                                        break
                                    print(f"      ↻ Toque {extra_idx}/3 em [{spec.label}]...")
                                    extra = capture_single_gesture(
                                        fd,
                                        wait_timeout_s=args.key_timeout,
                                        esc_history=esc_history,
                                        allow_triple_esc=(spec.code != 1),
                                    )
                                    if extra is not None:
                                        extra.trial_index = extra_idx
                                        trials.append(extra)

                            res = evaluate_key_trials(spec, block_name, trials)
                            all_results.append(res)

                            if res.status == "OK":
                                clean_ev = next(
                                    (tr.events[0] for tr in trials if len(tr.events) == 1 and tr.events[0].keycode == spec.code),
                                    first_trial.events[0],
                                )
                                sc_txt = f"0x{clean_ev.scancode:02x}" if clean_ev.scancode is not None else "?"
                                print(
                                    f"   ✅ OK — {clean_ev.key_symbol} "
                                    f"(code={clean_ev.keycode}, scan={sc_txt}, hold={clean_ev.hold_ms}ms)\n"
                                )
                            elif res.status in ("SHORT_MULTI", "SHORT_INTERMITTENT"):
                                st = res.delta_t_stats_ms or {}
                                tag = "CURTO CONFIRMADO" if res.status == "SHORT_MULTI" else "CURTO INTERMITENTE / ESBARRÃO"
                                print(
                                    f"   🚨 {tag} ({res.anomaly_rate}): {' + '.join(res.observed_symbols)} | "
                                    f"Δt méd={st.get('mean_ms', 0):.3f}ms (mín={st.get('min_ms', 0):.3f}, máx={st.get('max_ms', 0):.3f}) | "
                                    f"ordem: {res.order_summary}\n"
                                )
                            elif res.status == "CHATTER":
                                print(f"   ⚡ REPIQUE (BOUNCE {res.anomaly_rate}) em: {', '.join(res.observed_symbols)}\n")
                            else:
                                print(f"   ❓ Keycode divergente ({res.anomaly_rate}): {', '.join(res.observed_symbols)}\n")

                except GrabSafetyTimeout as exc:
                    print(f"\n⏰ {exc}")
                    print("   Teclado liberado! Você pode pressionar ENTER para continuar das teclas restantes.")
                    sub_part += 1
                    generate_reports(chosen_dev, layout, include_numpad, use_grab, all_results, out_dir)
                    continue
                except EmergencyEscapeAbort as exc:
                    print(f"\n🛑 {exc} Teclado liberado com sucesso!")
                    abort_all = True
                    break

                if pause_for_safety_lease and pending_specs:
                    print(
                        "🔓 Pausa preventiva de segurança (limite de captura contínua <= 50s atingido) — "
                        "teclado liberado!"
                    )
                    sub_part += 1
                    generate_reports(chosen_dev, layout, include_numpad, use_grab, all_results, out_dir)
                else:
                    print(f"🔓 {block_name} concluído — teclado 100% liberado!")
                    generate_reports(chosen_dev, layout, include_numpad, use_grab, all_results, out_dir)

            if abort_all:
                break

    except KeyboardInterrupt:
        print("\n\n🛑 Interrompido pelo usuário (Ctrl+C). Teclado liberado.")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not all_results:
        print("\nNenhum resultado coletado.")
        return 0

    json_path, md_path, compact_summary = generate_reports(
        chosen_dev, layout, include_numpad, use_grab, all_results, out_dir
    )

    print("\n" + "=" * 74)
    print(" 📊 DIAGNÓSTICO CONCLUÍDO — ARQUIVOS SALVOS:")
    print(f"  • Markdown: {md_path}")
    print(f"  • JSON:     {json_path}")
    print("=" * 74)
    print("\n📋 COPIE COM O MOUSE O BLOCO ABAIXO E COLE NO CHAT DO ANTIGRAVITY:\n")
    print(compact_summary)
    print()
    return 0


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Diagnóstico completo de matriz de teclado físico via Linux evdev (Etapa 1)."
    )
    parser.add_argument("--device", help="Caminho explícito do dispositivo (ex: /dev/input/event3)")
    parser.add_argument("--layout", choices=["ABNT2", "US", "abnt2", "us"], help="Layout físico do teclado")
    parser.add_argument(
        "--numpad",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Incluir ou não bloco do teclado numérico (--numpad / --no-numpad)",
    )
    parser.add_argument(
        "--no-grab",
        action="store_true",
        help="Não usar EVIOCGRAB (mantém eventos indo para o X11 durante o teste)",
    )
    parser.add_argument(
        "--key-timeout",
        type=float,
        default=4.5,
        help="Segundos para pular automaticamente uma tecla morta/ausente (padrão: 4.5s)",
    )
    parser.add_argument(
        "--block",
        type=int,
        default=None,
        help="Executar apenas um bloco específico (1 a 5)",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Diretório de saída dos relatórios JSON/Markdown (padrão: reports)",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    sys.exit(run_interactive_diagnostic(parse_args()))
