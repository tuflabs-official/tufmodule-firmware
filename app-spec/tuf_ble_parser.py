# TuFModule BLE 데이터 규격 — 참고 파서 (파이썬 3.7 이상, 표준 라이브러리만)
# 규격서: 같은 폴더의 README.md (배포판 3, 데이터 규격 번호 profileVer 6 — profileVer 5 · 4 모듈도 읽음, 5에는 0x0C TRAFFIC · 0x0D DRIVE_SET · 가속 페달이 없고 4에는 0x0B CHARGE도 없음)
# 이용 조건: 개인적인 사용은 자유롭게 하셔도 됩니다. 상업적 사용(판매 · 유료 앱 · 제품에 넣기 등)은 허용하지 않습니다.
#            상업적 사용을 원하시면 TuFLabs(터프랩스) 메일 tuflabs@naver.com으로 문의해 주세요.
# 쓰는 법: python3 tuf_ble_parser.py  → 규격서 10절 시험 벡터를 풀어 출력 (앱 파서 결과와 비교)
#          다른 코드에서는 blocks() · decode_data() · decode_info()를 가져다 씀
# 규칙 (규격서 9절): 리틀 엔디언 · 모르는 블록은 len만큼 건너뜀 · 블록이 길면 아는 길이까지만 · 짧으면 없는 필드는 None
#   OPEN_DATA 블록: 0x01 DRIVE · 0x02 LAMP · 0x03 ADAS · 0x04 BODY · 0x05 BATTERY · 0x06 CLIMATE
#                   0x07 TIRE · 0x08 POWER · 0x09 POWER_LIMIT · 0x0A TIME · 0x0B CHARGE · 0x0C TRAFFIC · 0x0D DRIVE_SET
import datetime
import struct

PROFILE_MIN = 4                        # 읽을 수 있는 가장 낮은 데이터 규격 번호 (4 = 0x0B ~ 0x0D 없음, 5 = 0x0B까지, 6 = 0x0D까지, 더 크면 9절 규칙대로 읽음, 4보다 작으면 지원하지 않는 모듈)
DRIVE, LAMP, ADAS, BODY, BATTERY, CLIMATE, TIRE, POWER, PLIMIT, TIME, CHARGE, TRAFFIC, DRIVE_SET = range(0x01, 0x0E)
NAMES = {DRIVE: "DRIVE", LAMP: "LAMP", ADAS: "ADAS", BODY: "BODY", BATTERY: "BATTERY", CLIMATE: "CLIMATE",
         TIRE: "TIRE", POWER: "POWER", PLIMIT: "POWER_LIMIT", TIME: "TIME", CHARGE: "CHARGE",
         TRAFFIC: "TRAFFIC", DRIVE_SET: "DRIVE_SET"}
GEAR = {1: "P", 2: "R", 3: "N", 4: "D"}
AP = {0: "꺼짐", 1: "쓸 수 없음", 2: "쓸 수 있음", 3: "켜짐", 4: "켜짐(제한)", 5: "켜짐(내비)", 6: "켜짐(FSD)", 8: "중단 중"}
TELLTALE = {0: "꺼짐", 1: "켜짐", 2: "깜빡임"}   # 3 = 모름
CHARGE_STATE = {0: "DISCONNECTED", 1: "NO_POWER", 2: "ABOUT_TO_CHARGE", 3: "CHARGING", 4: "CHARGE_COMPLETE", 5: "CHARGE_STOPPED", 6: "CALIBRATING"}   # 0xFF = 모름
BATT_THERM = {0: "DEFAULT", 1: "LOW_POWER_CHARGE", 2: "HIGH_POWER_CHARGE", 3: "CONNECTED_PRECONDITION", 4: "DISCONNECTED_PRECONDITION",
              5: "ACTIVE_HEAT_ON_NAV", 6: "PASSIVE_HEAT_ON_NAV", 7: "DRAGSTRIP", 8: "SOH_HEAT_PACK", 9: "ACTIVE_COOL_ON_NAV",
              10: "PASSIVE_COOL_ON_NAV", 11: "V2X_SESSION"}   # 0xFF = 모름
LIGHT = {0: "없음", 1: "빨강", 2: "초록", 3: "노랑", 4: "꺼짐", 5: "흰색", 6: "그 밖"}   # 0xFF = 모름
STOP_MODE = {0: "롤", 1: "크립", 2: "홀드"}            # 0xFF = 모름
DRIVE_MODE = {0: "컴포트", 1: "표준", 2: "성능"}      # 0xFF = 모름


def u8(p, o):
    return p[o] if len(p) > o else None


def u16(p, o):
    return struct.unpack_from("<H", p, o)[0] if len(p) >= o + 2 else None


def s16(p, o):
    return struct.unpack_from("<h", p, o)[0] if len(p) >= o + 2 else None


def u32(p, o):
    return struct.unpack_from("<I", p, o)[0] if len(p) >= o + 4 else None


def none_if(v, na):
    return None if v is None or v == na else v


def tenth(v):
    """s16 × 0.1 (0x7FFF = 값 없음)"""
    v = none_if(v, 0x7FFF)
    return None if v is None else v / 10


def utenth(v):
    """u16 × 0.1 (0xFFFF = 값 없음)"""
    v = none_if(v, 0xFFFF)
    return None if v is None else v / 10


def hundredth(v):
    """s16 × 0.01 (0x7FFF = 값 없음)"""
    v = none_if(v, 0x7FFF)
    return None if v is None else v / 100


def blocks(pkt):
    """[ver][seq] 뒤 블록을 (id, payload) 목록으로. 블록이 패킷 끝을 넘으면 거기서 멈춤."""
    if len(pkt) < 2:
        raise ValueError("헤더가 짧음")
    ver, seq = pkt[0], pkt[1]
    if ver != 1:
        raise ValueError("모르는 ver %d — 앱 업데이트 필요" % ver)
    out, i = [], 2
    while i + 2 <= len(pkt):
        bid, ln = pkt[i], pkt[i + 1]
        if i + 2 + ln > len(pkt):
            break                      # 잘린 블록은 버림
        out.append((bid, bytes(pkt[i + 2:i + 2 + ln])))
        i += 2 + ln
    return seq, out


def bits(b, kn, names):
    """값 비트 b · 앎 비트 kn → {이름: True/False/None(모름)}"""
    return {n: (bool(b >> i & 1) if kn >> i & 1 else None) for i, n in enumerate(names)}


def utc_text(utc, tz_min=None):
    if tz_min is None:
        return datetime.datetime.fromtimestamp(utc, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    t = datetime.datetime.fromtimestamp(utc + tz_min * 60, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    a = abs(tz_min)
    return "%s (UTC%s%d:%02d)" % (t, "-" if tz_min < 0 else "+", a // 60, a % 60)


def decode_data(bid, p):
    """OPEN_DATA 블록 하나를 풂. 모르는 블록은 None (건너뜀)"""
    if bid == DRIVE:                   # speed u16 · gear u8 · flags u8 (b0 = mph)
        g = u8(p, 2)
        fl = u8(p, 3) or 0
        return {"speed": none_if(u16(p, 0), 0xFFFF), "gear": GEAR.get(g) if g is not None else None,
                "unit": "mph" if fl & 1 else "km/h"}
    if bid == LAMP:                    # lamp · known · lamp2 · known2
        d = bits(u8(p, 0) or 0, u8(p, 1) or 0,
                 ["left_lit", "right_lit", "brake_pedal", "high_beam", "auto_high_beam_mode", "left_active", "right_active", "headlight"])
        d.update(bits(u8(p, 2) or 0, u8(p, 3) or 0, ["brake_light", "auto_hold"]))
        return d
    if bid == ADAS:                    # 오토파일럿 상태 · 사각지대 (왼 b0-1 · 오 b2-3) · 제한 속도
        ap, bsd, lim = u8(p, 0), u8(p, 1), u8(p, 2)
        side = lambda v: None if v == 3 else v
        return {"autopilot": None if ap in (None, 0xFF) else AP.get(ap),
                "bsd_left": None if bsd in (None, 0xFF) else side(bsd & 3),
                "bsd_right": None if bsd in (None, 0xFF) else side((bsd >> 2) & 3),
                "speed_limit": None if lim in (None, 0) else ("표지 없음" if lim == 0xFF else lim)}
    if bid == BODY:                    # 문 · 트렁크 · 프렁크 열림 (값 · 앎)
        return bits(u8(p, 0) or 0, u8(p, 1) or 0, ["앞왼", "앞오", "뒤왼", "뒤오", "트렁크", "프렁크"])
    if bid == BATTERY:                 # soc · rangeKm · 배터리 온도 평균 · 최저 · 최고
        return {"soc": none_if(u8(p, 0), 0xFF), "range_km": none_if(u16(p, 1), 0xFFFF),
                "batt_avg_C": tenth(s16(p, 3)), "batt_min_C": tenth(s16(p, 5)), "batt_max_C": tenth(s16(p, 7))}
    if bid == CLIMATE:
        return {"outside_C": tenth(s16(p, 0)), "cabin_C": tenth(s16(p, 2))}
    if bid == TIRE:                    # 0.025 bar (0xFE 범위 넘음 · 0xFF 모름), 경고 (flags b7 앎일 때만), 경고등 0 ~ 2 (3 모름)
        raw = [u8(p, i) for i in range(4)]
        bar = [None if r is None or r >= 0xFE else round(r * 0.025, 3) for r in raw]
        f = u8(p, 5)
        f = 0x03 if f is None else f
        w = u8(p, 4) if f & 0x80 else None
        return {"bar": bar, "psi": [None if b is None else int(b * 14.5038 + 0.5) for b in bar],
                "over_range": [r == 0xFE for r in raw],
                "warn_weak": None if w is None else [bool(w >> i & 1) for i in range(4)],
                "warn_strong": None if w is None else [bool(w >> (4 + i) & 1) for i in range(4)],
                "telltale": TELLTALE.get(f & 3)}
    if bid == POWER:                   # 전력 s16 0.1 kW (+ 사용 · − 회생) · 바이트 2 예약 (읽지 않음) · 가속도 s16 0.01 m/s² · 가속 페달 u8 % (profileVer 6부터, 5 B 블록이면 모름)
        return {"power_kW": tenth(s16(p, 0)), "accel_mps2": hundredth(s16(p, 3)), "accel_pedal_pct": none_if(u8(p, 5), 0xFF)}
    if bid == PLIMIT:
        return {"regen_max_kW": none_if(u8(p, 0), 0xFF), "drive_max_kW": none_if(u16(p, 1), 0xFFFF)}
    if bid == TIME:                    # UTC 초 (0 = 모름) · 시간대 분
        utc, tz = none_if(u32(p, 0), 0), s16(p, 4)
        return {"utc": utc, "tz_min": tz,
                "utc_text": None if utc is None else utc_text(utc),
                "local": None if utc is None or tz is None else utc_text(utc, tz)}
    if bid == CHARGE:                  # 충전 상태 · 배터리 온도 관리 (모르는 번호 = 모름) · 충전 전력 u16 0.1 kW · 완료까지 u16 분 · 완충까지 u16 0.1 kWh
        c, th = u8(p, 0), u8(p, 1)
        return {"charge": None if c is None else CHARGE_STATE.get(c), "batt_therm": None if th is None else BATT_THERM.get(th),
                "charge_kW": utenth(u16(p, 2)), "to_full_min": none_if(u16(p, 4), 0xFFFF), "to_full_kWh": utenth(u16(p, 6))}
    if bid == TRAFFIC:                 # 신호등 색 (모르는 번호 = 모름) · 거리 u8 m (254 = 254 m 이상). 참고용 — 운전 판단에 쓰지 않음
        c, ds = u8(p, 0), none_if(u8(p, 1), 0xFF)
        return {"light": None if c is None else LIGHT.get(c), "dist_m": ds, "dist_over": ds == 254}
    if bid == DRIVE_SET:               # 회생 제동 세기 설정 % · 정차 모드 · 주행 모드 (모르는 번호 = 모름)
        return {"regen_set_pct": none_if(u8(p, 0), 0xFF), "stop_mode": STOP_MODE.get(u8(p, 1)), "drive_mode": DRIVE_MODE.get(u8(p, 2))}
    return None                        # 모르는 블록: 건너뜀


def decode_info(bid, p):
    """OPEN_INFO 블록 하나를 풂. 모르는 블록은 None (건너뜀)"""
    if bid == 0x01:
        return {"profileVer": u8(p, 0), "mode": u8(p, 1), "fastHz": u8(p, 2)}
    if bid == 0x02:
        return {"module_fw": p.decode("ascii", "replace")}
    if bid == 0x03:
        return {"chassis": {1: "모델 3", 2: "모델 Y"}.get(u8(p, 0), "모름"), "mph": bool((u8(p, 1) or 0) & 1)}
    if bid == 0x04:
        ids = [i for i in range(len(p) * 8) if p[i // 8] >> (i % 8) & 1]
        return {"blocks": ids, "names": [NAMES.get(i, "?") for i in ids]}
    return None


def profile_supported(profile_ver):
    """OPEN_INFO PROFILE의 profileVer: 4 이상이면 읽음 (6보다 크면 9절 규칙대로, 5는 TRAFFIC · DRIVE_SET 없음, 4는 CHARGE도 없음), 4보다 작으면 지원하지 않는 모듈"""
    return profile_ver is not None and profile_ver >= PROFILE_MIN


# (이름, 종류, 16진) — 규격서 10절과 같은 순서
VECTORS = [
    ("10-1. 고속 묶음 (31 B)", "data", "01 2A 01 04 57 00 04 00 02 04 25 FF 01 03 03 03 03 01 50 08 06 7B 01 00 AB FF 00 0C 02 01 40"),
    ("10-2. 바로 바뀐 순간 — 왼쪽 지시등이 꺼진 반주기로 · BODY 이벤트 [1/2] (31 B)", "data", "01 2B 01 04 57 00 04 00 02 04 24 FF 01 03 03 03 03 01 50 08 06 7B 01 00 AB FF 00 0C 02 01 3F"),
    ("10-2. 바로 바뀐 순간 — 왼쪽 지시등이 꺼진 반주기로 · BODY 이벤트 [2/2] (6 B)", "data", "01 2C 04 02 10 3F"),
    ("10-3. 1초 묶음 [1/2] (60 B)", "data", "01 2D 01 04 57 00 04 00 02 04 24 FF 01 03 03 03 03 01 50 08 06 7B 01 00 A0 FF 00 0C 02 02 FE 04 02 10 3F 05 09 48 42 01 DC 00 D7 00 E6 00 06 04 78 00 D2 00 07 06 64 63 63 62 00 80"),
    ("10-3. 1초 묶음 [2/2] (30 B)", "data", "01 2E 09 03 65 7C 01 0D 03 32 02 01 0A 06 C0 59 11 6B 1C 02 0B 08 00 00 00 00 FF FF 9A 01"),
    ("10-3b. 1초 묶음 — MTU 23 (알림 다섯 개) [1/5] (19 B)", "data", "01 30 01 04 57 00 04 00 02 04 24 FF 01 03 03 03 03 01 50"),
    ("10-3b. 1초 묶음 — MTU 23 (알림 다섯 개) [2/5] (18 B)", "data", "01 31 08 06 7B 01 00 A0 FF 00 0C 02 02 FE 04 02 10 3F"),
    ("10-3b. 1초 묶음 — MTU 23 (알림 다섯 개) [3/5] (19 B)", "data", "01 32 05 09 48 42 01 DC 00 D7 00 E6 00 06 04 78 00 D2 00"),
    ("10-3b. 1초 묶음 — MTU 23 (알림 다섯 개) [4/5] (20 B)", "data", "01 33 07 06 64 63 63 62 00 80 09 03 65 7C 01 0D 03 32 02 01"),
    ("10-3b. 1초 묶음 — MTU 23 (알림 다섯 개) [5/5] (20 B)", "data", "01 34 0A 06 C0 59 11 6B 1C 02 0B 08 00 00 00 00 FF FF 9A 01"),
    ("10-3c. 회생 제동 중 (31 B)", "data", "01 37 01 04 57 00 04 00 02 04 00 FF 01 03 03 03 03 01 50 08 06 C3 FD 00 4E FF 05 0C 02 01 FF"),
    ("10-3d. 충전 중 — 1초 묶음 둘째 알림 (30 B)", "data", "01 3A 09 03 65 7C 01 0D 03 32 02 01 0A 06 C0 59 11 6B 1C 02 0B 08 03 02 E4 02 5F 00 9D 01"),
    ("10-3e. 내비 목적지(급속 충전기)로 가며 배터리 예열 중 — 1초 묶음 둘째 알림 (30 B)", "data", "01 3C 09 03 65 7C 01 0D 03 32 02 01 0A 06 C0 59 11 6B 1C 02 0B 08 00 05 00 00 FF FF 9A 01"),
    ("10-3f. 주행 설정이 바뀐 순간 — 고속 묶음 끝에 DRIVE_SET (36 B)", "data", "01 3E 01 04 57 00 04 00 02 04 00 FF 00 03 03 03 02 00 50 08 06 F4 01 00 64 00 2A 0C 02 02 FF 0D 03 64 01 02"),
    ("10-4. 값 없음 — 알림을 켠 직후 차 신호를 아직 못 받음 (1초 묶음, MTU 64) [1/2] (60 B)", "data", "01 00 01 04 FF FF 07 00 02 04 00 00 00 00 03 03 FF FF 00 08 06 FF 7F 00 FF 7F FF 0C 02 FF FF 04 02 00 00 05 09 FF FF FF FF 7F FF 7F FF 7F 06 04 FF 7F FF 7F 07 06 FF FF FF FF 00 03"),
    ("10-4. 값 없음 — 알림을 켠 직후 차 신호를 아직 못 받음 (1초 묶음, MTU 64) [2/2] (30 B)", "data", "01 01 09 03 FF FF FF 0D 03 FF FF FF 0A 06 00 00 00 00 1C 02 0B 08 FF FF FF FF FF FF FF FF"),
    ("10-5. 나중 판 모듈 (48 B) — 이 문서 기준 앱도 그대로 동작해야 함 (48 B)", "data", "01 05 01 06 57 00 04 00 2C 01 02 06 80 FF 00 03 AA BB 03 03 03 00 50 08 08 7B 01 00 AB FF 0C 38 FF 0C 03 01 40 03 0D 04 32 02 01 09 1F 02 AA BB"),
    ("10-6. OPEN_INFO (33 B)", "info", "01 00 01 03 06 00 0A 02 0A 32 36 31 32 32 32 32 33 30 6D 03 02 02 00 04 08 FE 3F 00 00 00 00 00 00"),
    ("10-6b. OPEN_INFO — profileVer 4 모듈 (33 B)", "info", "01 00 01 03 04 00 0A 02 0A 32 36 31 32 30 33 31 32 33 6D 03 02 02 00 04 08 FE 07 00 00 00 00 00 00"),
    ("10-6c. OPEN_INFO — profileVer 5 모듈 (33 B)", "info", "01 00 01 03 05 00 0A 02 0A 32 36 31 32 31 35 31 37 33 6D 03 02 02 00 04 08 FE 0F 00 00 00 00 00 00"),
]

if __name__ == "__main__":
    import sys
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    for name, kind, hx in VECTORS:
        pkt = bytes.fromhex(hx)
        seq, bl = blocks(pkt)
        print("== %s (%d B, seq %d)" % (name, len(pkt), seq))
        if kind == "info":
            for bid, p in bl:
                d = decode_info(bid, p)
                print("  0x%02X len %d: %s" % (bid, len(p), "건너뜀 (모르는 블록)" if d is None else d))
            pf = dict(bl).get(0x01)
            pv = u8(pf, 0) if pf else None
            print("  → profileVer %s: %s" % (pv, "읽음" if profile_supported(pv) else "지원하지 않는 모듈 (펌웨어 업데이트 안내)"))
            continue
        for bid, p in bl:
            d = decode_data(bid, p)
            if d is None:
                print("  0x%02X len %d: 건너뜀 (모르는 블록)" % (bid, len(p)))
            else:
                print("  0x%02X %s len %d: %s" % (bid, NAMES[bid], len(p), d))
