ARCHS = arm64
TARGET = iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Instagram

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = DualGramManager
DualGramManager_FILES = Manager.mm
DualGramManager_CFLAGS = -fobjc-arc -Wall -Wextra
DualGramManager_CCFLAGS = -std=c++17
DualGramManager_FRAMEWORKS = UIKit Foundation
DualGramManager_LDFLAGS = -Wl,-install_name,@rpath/DualGramManager.dylib

include $(THEOS_MAKE_PATH)/tweak.mk
