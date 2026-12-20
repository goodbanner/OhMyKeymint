LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := rkpvb_va
LOCAL_SRC_FILES := rkpvb_va.c rkpvb_kimg.c
LOCAL_CFLAGS := -std=c11 -O2 -Wall -Wextra -fvisibility=hidden
# static so it runs in any context (post-fs-data, a bare adb shell) with no
# dependency on the device's dynamic linker state
LOCAL_LDFLAGS := -static
include $(BUILD_EXECUTABLE)
