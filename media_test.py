#!/usr/bin/env python3
"""a-Shell mini에서 오디오 재생/일시정지/다시 재생이 되는지 확인하는 테스트.

사용법: python3 media_test.py [파일]     (기본값: 이 스크립트 옆의 silence.m4a)

무음 파일은 귀로 확인할 수 없으므로 재생 위치가 움직이는지로 판정한다.
결과는 화면과 media_test.log에 함께 남는다. 앱이 강제 종료되면
로그의 마지막 줄이 문제가 생긴 단계다.
"""
import ctypes
import os
import platform
import sys
import time
from ctypes import POINTER, byref, c_bool, c_char_p, c_double, c_long, c_ulong, c_void_p

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(HERE, "media_test.log")
NOTIFY_OTHERS_ON_DEACTIVATION = 1

objc = None


class TestError(Exception):
    pass


def log(text):
    print(text, flush=True)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(text + "\n")


def load_objc():
    global objc
    objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
    ctypes.CDLL("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
    objc.objc_getClass.restype = c_void_p
    objc.objc_getClass.argtypes = [c_char_p]
    objc.sel_registerName.restype = c_void_p
    objc.sel_registerName.argtypes = [c_char_p]
    objc.objc_autoreleasePoolPush.restype = c_void_p
    objc.objc_autoreleasePoolPush.argtypes = []
    objc.objc_autoreleasePoolPop.restype = None
    objc.objc_autoreleasePoolPop.argtypes = [c_void_p]


def cls(name):
    found = objc.objc_getClass(name.encode())
    if not found:
        raise TestError(f"{name} 클래스를 찾을 수 없음")
    return found


def send(target, selector, *args, restype=c_void_p, argtypes=()):
    # arm64에서는 objc_msgSend를 메서드의 실제 형식으로 바꿔 불러야 한다.
    prototype = ctypes.CFUNCTYPE(restype, c_void_p, c_void_p, *argtypes)
    function = ctypes.cast(objc.objc_msgSend, prototype)
    return function(target, objc.sel_registerName(selector.encode()), *args)


def error_text(error):
    if not error.value:
        return "이유를 알 수 없음"
    description = send(error, "localizedDescription")
    text = send(description, "UTF8String", restype=c_char_p)
    return (text or b"").decode("utf-8", "replace")


def activate_session():
    session = send(cls("AVAudioSession"), "sharedInstance")
    error = c_void_p()
    ok = send(session, "setActive:error:", True, byref(error),
              restype=c_bool, argtypes=(c_bool, POINTER(c_void_p)))
    if not ok:
        raise TestError(f"오디오 세션을 켤 수 없음: {error_text(error)}")
    return session


def deactivate_session(session):
    # 테스트 때문에 멈춘 다른 앱의 음악이 다시 이어질 수 있게 한다.
    send(session, "setActive:withOptions:error:", False,
         NOTIFY_OTHERS_ON_DEACTIVATION, None,
         restype=c_bool, argtypes=(c_bool, c_ulong, POINTER(c_void_p)))


class Player:
    def __init__(self, path):
        ns_path = send(cls("NSString"), "stringWithUTF8String:", path.encode("utf-8"),
                       argtypes=(c_char_p,))
        url = send(cls("NSURL"), "fileURLWithPath:", ns_path, argtypes=(c_void_p,))
        error = c_void_p()
        self.obj = send(send(cls("AVAudioPlayer"), "alloc"),
                        "initWithContentsOfURL:error:", url, byref(error),
                        argtypes=(c_void_p, POINTER(c_void_p)))
        if not self.obj:
            raise TestError(f"파일을 열 수 없음: {error_text(error)}")
        # 짧은 파일도 테스트 도중 끝나지 않도록 무한 반복한다.
        send(self.obj, "setNumberOfLoops:", -1, restype=None, argtypes=(c_long,))

    def play(self):
        return send(self.obj, "play", restype=c_bool)

    def pause(self):
        send(self.obj, "pause", restype=None)

    def close(self):
        send(self.obj, "stop", restype=None)
        send(self.obj, "release", restype=None)
        self.obj = None

    @property
    def playing(self):
        return send(self.obj, "isPlaying", restype=c_bool)

    @property
    def position(self):
        return send(self.obj, "currentTime", restype=c_double)

    @property
    def duration(self):
        return send(self.obj, "duration", restype=c_double)


def check(player, name, should_play):
    time.sleep(0.5)
    positions = []
    for _ in range(8):
        positions.append(player.position)
        time.sleep(0.23)
    moving = max(positions) - min(positions) > 0.01
    ok = moving == should_play and player.playing == should_play
    log(f"  {'성공' if ok else '실패'}: {name} "
        f"(위치 {positions[0]:.2f}초 -> {positions[-1]:.2f}초, "
        f"{'움직임' if moving else '멈춤'})")
    return ok


def run(path):
    log("[1] iOS 오디오 기능 불러오기")
    load_objc()
    pool = objc.objc_autoreleasePoolPush()
    session = player = None
    try:
        log("[2] 파일 열기")
        player = Player(path)
        log(f"  성공: 길이 {player.duration:.2f}초")

        log("[3] 오디오 세션 켜기")
        session = activate_session()

        log("[4] 재생")
        if not player.play():
            raise TestError("재생을 시작할 수 없음")
        results = [check(player, "재생", True)]

        log("[5] 일시정지")
        player.pause()
        results.append(check(player, "일시정지", False))

        log("[6] 다시 재생")
        if not player.play():
            raise TestError("다시 재생할 수 없음")
        results.append(check(player, "다시 재생", True))
        return all(results)
    finally:
        if player:
            player.close()
        if session:
            deactivate_session(session)
        objc.objc_autoreleasePoolPop(pool)


def main():
    path = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "silence.m4a")
    with open(LOG_PATH, "w", encoding="utf-8"):
        pass
    log(f"Python {platform.python_version()} / {sys.platform} / {platform.machine()}")
    log(f"파일: {os.path.basename(path)}")
    if not os.path.isfile(path):
        log(f"결과: 실패 - 파일이 없음: {path}")
        return 1
    try:
        ok = run(path)
    except KeyboardInterrupt:
        log("결과: 사용자가 중단함")
        return 130
    except Exception as e:
        log(f"결과: 실패 - {type(e).__name__}: {e}")
        return 1
    log("결과: 모두 성공" if ok else "결과: 일부 실패")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
