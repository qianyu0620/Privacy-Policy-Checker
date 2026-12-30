# -*- coding: utf-8 -*-
"""业务功能画像提取与加固壳/跨端框架识别（纯标准库，只读）。

目标：
  1. 识别国内主流 Android 加固壳（奇虎 360 加固保、腾讯乐固、梆梆加固、爱加密、
     百度加固、网易易盾加固、阿里聚安全、顶象加固），提示静态解析盲区并抑制
     「权限未使用」误报；
  2. 识别跨端框架容器（Flutter、React Native、DCloud uni-app/5+、Cordova、
     Capacitor、腾讯 X5 WebView、蚂蚁 mPaaS）及敏感 JS/插件通道；
  3. 将零散的权限、系统 API、国内 SDK 封装入口、ObjC 类/选择器、Info.plist 用途、
     小程序能力聚合为最多 15 类国内审计高频「业务功能画像（features）」，
     支撑隐私政策功能章节交叉核对与人工快速核查。
"""
from __future__ import annotations

import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

from .limits import ZIP_ERRORS
from .safety import safe_name

# 加固壳特征：(显示名称, applicationName 前缀/子串, .so 特征, asset 特征, sdk_id)
_PACKER_SIGNS: List[Tuple[str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]] = [
    ("360 加固保", ("com.stub.StubApp", "com.qihoo.util", ".StubApp"), ("libjiagu.so", "libjiagu_a64.so", "libjiagu_x86.so", "libprotectClass.so", "libjg*_a64.so"), (".jgapp",), ("com.qihoo.util",)),
    ("腾讯乐固", ("com.tencent.StubShell",), ("libshella.so", "libtup.so", "libtosprotection"), ("0OO00l111l1l",), ("com.tencent.legu",)),
    ("梆梆加固", ("com.secneo.apkwrapper", "com.secshell"), ("libDexHelper.so", "libsecexe.so", "libsecmain.so", "libchaosvmp.so"), (), ("com.secneo",)),
    ("爱加密", ("s.h.e.l.l.S", "com.ijiami", "com.shell.SuperApplication"), ("libexec.so", "libexecmain.so"), ("ijiami.dat", "ijiami.ajm"), ("com.ijiami",)),
    ("百度应用加固", ("com.baidu.protect",), ("libbaiduprotect.so",), (), ("com.baidu.protect",)),
    ("网易易盾加固", ("com.netease.nis.wrapper",), ("libnesec.so",), (), ()),
    ("阿里聚安全", ("com.ali.mobisecenhance",), ("libmobisec.so", "libzumain.so"), (), ()),
    ("顶象加固", ("com.dx.mobile",), ("libdxbase.so",), (), ()),
    ("DEX-VMP 虚拟化壳", (), ("libdexvmp.so", "libnmvmp.so"), (), ()),
    ("娜迦加固", ("com.nagain",), ("libddog.so", "libfdog.so"), (), ()),
    ("通付盾加固", ("com.payegis",), ("libegis.so", "libNSaferOnly.so", "libegisboot.so"), (), ()),
    ("几维安全加固", ("com.kiwisec",), ("libkwscmm.so", "libkwslinker.so"), (), ()),
    ("深思数盾 Virbox", (), ("libvirbox32.so", "libvirbox64.so"), (), ()),
    ("海云安加固", (), ("libitsec.so",), (), ()),
    ("网秦安全加固", (), ("libnqshield.so",), (), ()),
]

# 跨端容器特征：(显示名称, package/entry 关键字, .so 特征, asset 特征, framework/sdk_id)
_FRAMEWORK_SIGNS: List[Tuple[str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]] = [
    ("Flutter", ("io.flutter",), ("libflutter.so", "libapp.so"), ("flutter_assets",), ("Flutter", "io.flutter")),
    ("React Native", ("com.facebook.react", "com.facebook.hermes"), ("libreactnativejni.so", "libhermes.so", "librnoh.so", "librnoh_app.so"), ("index.android.bundle", "bundle.harmony.js"), ("React", "hermes", "com.facebook.react")),
    ("DCloud uni-app / 5+", ("io.dcloud",), (), ("dcloud_control.xml", "dcloud_properties.xml"), ("DCUniMP", "io.dcloud")),
    ("Apache Weex", ("com.taobao.weex", "org.apache.weex"), ("libweexcore.so",), (), ("com.taobao.weex",)),
    ("Apache Cordova", ("org.apache.cordova",), (), ("www/cordova.js",), ("Cordova", "org.apache.cordova")),
    ("Capacitor", ("com.getcapacitor",), (), ("capacitor.config.json",), ("Capacitor", "com.getcapacitor")),
    ("腾讯 X5 WebView", ("com.tencent.smtt",), ("libmttwebview.so",), (), ("com.tencent.smtt",)),
    ("蚂蚁 mPaaS", ("com.alipay.mobile", "com.mpaas"), (), (), ("MPaaS", "com.alipay.mobile", "ant.mpaas")),
]

# uni-app / 5+ JS 侧高频敏感 API 关键字
_UNIAPP_API_TOKENS = (
    "uni.getLocation",
    "uni.chooseLocation",
    "uni.getSystemInfo",
    "uni.getClipboardData",
    "uni.login",
    "uni.requestPayment",
    "uni.scanCode",
    "uni.chooseImage",
    "uni.onAccelerometerChange",
    "plus.device",
    "plus.geolocation",
    "plus.contacts",
    "univerify",
)

# 15 类国内合规审计高频业务功能画像定义
_FEATURE_DEFS: List[Dict[str, Any]] = [
    {
        "id": "map_location",
        "name": "地图定位与位置服务",
        "sdkIds": ("com.amap.api", "com.baidu.map", "com.tencent.map", "com.google.maps", "com.qq.map.wx", "com.indoor.location"),
        "sdkCats": ("地图定位",),
        "perms": ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "ACCESS_WIFI_STATE", "LOCATION", "APPROXIMATELY_LOCATION", "LOCATION_IN_BACKGROUND", "GET_WIFI_INFO"),
        "apis": ("getLastKnownLocation", "requestLocationUpdates", "getCellLocation", "getAllCellInfo", "AMapLocationClient", "AMapLocationManager", "BDAbstractLocationListener", "TencentLocationManager", "TencentLBSLocationManager", "BMKLocationManager", "FusedLocationProviderClient", "CLLocationManager", "startUpdatingLocation", "requestAlwaysAuthorization", "allowsBackgroundLocationUpdates", "wx.getLocation", "wx.chooseLocation", "wx.getFuzzyLocation", "my.getLocation", "AMapWX", "QQMapWX", "BMapWX", "amap_flutter_location", "flutter.baseflow.com/geolocator", "uni.getLocation", "plus.geolocation", "@ohos.geoLocationManager", "@ohos:geoLocationManager"),
        "usageKeys": ("NSLocationWhenInUseUsageDescription", "NSLocationAlwaysAndWhenInUseUsageDescription", "NSLocationAlwaysUsageDescription"),
        "infoTypes": ["位置信息", "经纬度", "基站/WiFi 信息"],
        "rules": ["5.7.7.1", "5.3.2.2", "5.3.3.2", "5.5.2.3"],
        "policyTerms": ("位置", "定位", "地理", "经纬度", "地图", "轨迹", "常去地点"),
        "crossCheck": True,
    },
    {
        "id": "onekey_login",
        "name": "运营商本机号码一键登录",
        "sdkIds": ("com.cmic", "com.chinatelecom", "com.unicom", "com.aliyun.auth", "cn.jiguang.verify", "com.getui.gy", "com.chuanglan.shanyan", "com.mob.secverify"),
        "sdkCats": (),
        "perms": (),
        "apis": ("AuthnHelper", "UniAccountHelper", "CtAuth", "PhoneNumberAuthHelper", "Lcn/jiguang/verifysdk/api/JVerificationInterface;", "JVerificationInterface.loginAuth", "GYManager", "OneKeyLoginManager", "SecVerify", "UASDKLogin", "TXCommonHandler", "JVERIFICATIONService", "EAccountHYSDK", "UniAuthHelper", "univerify", "open-type:getPhoneNumber", "open-type:getRealtimePhoneNumber", "wx.getPhoneNumber", "getPhoneNumber"),
        "usageKeys": (),
        "infoTypes": ["手机号", "运营商网络类型", "IP 地址"],
        "rules": ["5.1.3.1", "5.7.3.1", "5.5.2.3"],
        "policyTerms": ("一键登录", "本机号码", "号码认证", "手机号", "运营商", "中国移动", "中国联通", "中国电信"),
        "crossCheck": True,
    },
    {
        "id": "social_login_share",
        "name": "第三方账号登录与社交分享",
        "sdkIds": ("com.tencent.mm.opensdk", "com.tencent.tauth", "com.sina.weibo", "com.umeng.share", "cn.sharesdk", "com.bytedance.douyin", "com.meituan.opensdk", "com.bilibili", "com.xingin", "com.vivo.account", "com.heytap.openid"),
        "sdkCats": (),
        "perms": (),
        "apis": ("WXApi", "sendReq", "TencentOAuth", "WeiboSDK", "UMShareAPI", "UMSocialManager", "wx.login", "wx.getUserProfile", "my.getAuthCode", "fluwx"),
        "usageKeys": (),
        "infoTypes": ["第三方账号标识（OpenID/UnionID）", "头像与昵称"],
        "rules": ["5.1.3.3", "5.5.1.1", "5.5.3.1"],
        "policyTerms": ("微信", "QQ", "微博", "第三方登录", "授权登录", "分享", "社交账号", "OpenID", "抖音"),
        "crossCheck": True,
    },
    {
        "id": "payment",
        "name": "在线支付与金融交易",
        "sdkIds": ("com.alipay", "com.unionpay", "com.tencent.mm.opensdk.pay", "com.jdpaysdk", "com.cmbchina.pb", "com.icbc.paysdk", "com.abchina.pbsdk", "com.ccb.pay", "com.boc.epay", "com.bankcomm.bcmpay"),
        "sdkCats": ("支付",),
        "perms": (),
        "apis": ("PayTask", "UPPayAssistEx", "AlipaySDK", "wx.requestPayment", "wx.requestOrderPayment", "my.tradePay", "tobias", "uni.requestPayment", "io.dcloud.feature.payment"),
        "usageKeys": (),
        "infoTypes": ["订单信息", "支付交易状态", "账号信息"],
        "rules": ["5.7.13.1", "5.1.3.1"],
        "policyTerms": ("支付", "付款", "交易", "支付宝", "微信支付", "银联", "云闪付", "结算"),
        "crossCheck": True,
    },
    {
        "id": "push_autostart",
        "name": "消息推送与后台关联唤醒",
        "sdkIds": ("cn.jpush", "com.igexin", "com.umeng.push", "com.tencent.tpush", "com.coloros.mcs", "com.vivo.push", "com.xiaomi.push", "com.huawei.hms", "com.meizu.push", "com.alibaba.push", "com.hihonor.push", "com.google.firebase", "com.alipay.pushsdk"),
        "sdkCats": ("推送通知",),
        "perms": ("RECEIVE_BOOT_COMPLETED", "SCHEDULE_EXACT_ALARM", "USE_EXACT_ALARM", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "POST_NOTIFICATIONS", "KEEP_BACKGROUND_RUNNING", "KEEP_BACKGROUND_RUNNING_SYSTEM", "PUBLISH_AGENT_REMINDER"),
        "apis": ("JPushInterface", "JPUSHService", "GeTuiSdk", "PushManager", "PushAgent", "XGPushManager", "MiPushClient", "HeytapPushManager", "startForegroundService", "setExactAndAllowWhileIdle", "jpush_flutter", "UNUserNotificationCenter", "@ohos:resourceschedule.backgroundTaskManager", "@hms:core.push.pushService", "@kit.PushKit"),
        "usageKeys": (),
        "infoTypes": ["推送令牌（Token）", "设备标识", "通知开关状态"],
        "rules": ["5.2.4.3", "5.4.6.1", "5.3.3.2"],
        "policyTerms": ("推送", "通知", "消息提醒", "自启动", "后台"),
        "crossCheck": True,
    },
    {
        "id": "ads_shake",
        "name": "广告变现与摇一摇传感器交互",
        "sdkIds": ("com.bytedance.openadsdk", "com.qq.e", "com.kwad", "com.baidu.mobads", "com.mbridge", "com.applovin", "com.unity3d.ads", "com.vungle", "com.xiaomi.ad", "com.opos.mobad", "com.vivo.mobilead", "com.alimama", "topon", "tradplus", "inmobi", "com.sigmob", "com.jd.ad", "com.beizi.ad"),
        "sdkCats": ("广告营销",),
        "perms": (),
        "apis": ("TTAdSdk", "GDTAdSdk", "KsAdSDK", "ATSDK", "BUAdSDKManager", "GDTSDKConfig", "KSAdSDKManager", "getDefaultSensor", "SensorEventListener", "CMMotionManager", "startAccelerometerUpdates", "startGyroUpdates", "startDeviceMotionUpdates", "wx.onAccelerometerChange", "wx.startAccelerometer", "wx.onGyroscopeChange", "uni.onAccelerometerChange", "wxml:ad", "wxml:ad-custom"),
        "usageKeys": ("NSMotionUsageDescription", "NSUserTrackingUsageDescription"),
        "infoTypes": ["广告标识（OAID/IDFA）", "传感器数据（加速度计/陀螺仪）", "广告交互行为"],
        "rules": ["5.2.4.1", "5.2.4.3", "5.7.10.1", "5.8.7.1"],
        "policyTerms": ("广告", "营销", "个性化", "定向推送", "商业推广", "传感器", "摇一摇", "推广"),
        "crossCheck": True,
    },
    {
        "id": "analytics_crash",
        "name": "统计埋点、归因与崩溃监控",
        "sdkIds": ("com.umeng", "com.tencent.mta", "com.tencent.beacon", "com.baidu.mobstat", "com.growingio", "com.sensorsdata", "cn.thinkingdata", "com.analysys", "com.tendcloud", "com.reyun", "volc.applog", "com.tencent.bugly", "com.umeng.crash", "com.pgyer", "com.bugtags", "com.kscrash", "com.aladdin.miniapp", "com.sensorsdata.miniapp", "com.umeng.miniapp", "com.bonree.sdk", "com.uc.crashsdk", "com.alibaba.analytics", "com.networkbench"),
        "sdkCats": ("统计分析", "崩溃监控"),
        "perms": (),
        "apis": ("UMConfigure", "SensorsDataAPI", "SensorsAnalyticsSDK", "AppLog", "UserAction", "CrashReport", "wx.uma", "sensors_analytics_flutter_plugin"),
        "usageKeys": (),
        "infoTypes": ["页面访问与点击行为", "崩溃日志", "设备基础信息"],
        "rules": ["5.2.1.4", "5.2.1.6", "5.7.3.1"],
        "policyTerms": ("统计", "分析", "日志", "崩溃", "故障", "性能"),
        "crossCheck": False,
    },
    {
        "id": "device_id_antifraud",
        "name": "设备标识（OAID/指纹）与反欺诈风控",
        "sdkIds": ("com.bun.miitmdid", "com.gzuliyujiang.oaid", "com.alibaba.utdid", "com.tongdun", "com.geetest", "com.ishumei", "com.dingxiang", "com.tencent.captcha", "com.netease.nis", "com.shuzilm", "com.zx.sdk", "com.alibaba.wireless.security", "com.bangcle.everisk", "com.tencent.turingcam", "com.tencent.qimei"),
        "sdkCats": ("风控安全",),
        "perms": ("READ_PHONE_STATE", "APP_TRACKING_CONSENT", "STORE_PERSISTENT_DATA"),
        "apis": ("getDeviceId", "getImei", "getMeid", "getSubscriberId", "getMacAddress", "getSerial", "getOAID", "ANDROID_ID", "MdidSdkHelper", "AdvertisingIdClient", "IdentifierManager", "UTDevice", "SmAntiFraud", "FMAgent", "FMDeviceManager", "DXRisk", "MediaDrm", "SystemProperties", "ZXManager", "/sys/class/net/wlan0/address", "identifierForVendor", "advertisingIdentifier", "ASIdentifierManager", "SecItemCopyMatching", "plus.device", "dev.fluttercommunity.plus/device_info", "@ohos.identifier.oaid", "@ohos:identifier.oaid", "@ohos:deviceInfo", "@ohos:security.asset", "@ohos:security.huks", "deviceInfo.ODID"),
        "usageKeys": (),
        "infoTypes": ["IMEI/MEID/OAID/IDFA/IDFV", "MAC 地址", "设备指纹"],
        "rules": ["5.7.3.1", "5.8.7.1", "5.2.1.4"],
        "policyTerms": ("设备信息", "设备标识", "OAID", "IMEI", "IDFA", "风控", "反欺诈", "安全"),
        "crossCheck": False,
    },
    {
        "id": "biometric_kyc",
        "name": "实人认证与生物识别核身",
        "sdkIds": ("com.megvii", "com.sensetime", "com.tencent.youtu", "com.alibaba.security", "com.tencent.wbcloud", "com.baidu.idl.face", "com.dtf.face", "com.esandinfo"),
        "sdkCats": (),
        "perms": ("USE_BIOMETRIC", "USE_FINGERPRINT", "BODY_SENSORS", "ACCESS_BIOMETRIC", "ACCESS_FIDO2_ONLINEAUTH"),
        "apis": ("BiometricPrompt", "FaceID", "LAContext", "WbCloudFaceVerifySdk", "WBFaceVerifyCustomerService", "ZIMFacade", "wx.startFacialRecognitionVerify", "wx.startFacialRecognitionVerifyAndUploadVideo", "wx.startSoterAuthentication", "wx.initFaceDetect", "wx.faceDetect", "@ohos:userIAM.userAuth", "@hms:security.fido2"),
        "usageKeys": ("NSFaceIDUsageDescription", "NSSensorKitUsageDescription"),
        "infoTypes": ["人脸生物特征", "活体检测视频/图像", "指纹/面容"],
        "rules": ["5.7.8.1", "5.2.2.1"],
        "policyTerms": ("人脸", "实人", "活体", "生物识别", "指纹", "面容", "身份核验"),
        "crossCheck": True,
    },
    {
        "id": "media_av_voice",
        "name": "扫码拍摄、音视频通话与语音识别",
        "sdkIds": ("com.tencent.trtc", "io.agora", "im.zego", "com.aliyun.player", "com.ksyun", "com.alibaba.livecloud", "com.iflytek", "com.baidu.speech", "com.ezviz", "com.lechange", "tv.danmaku.ijk.media", "com.google.mlkit.barcode", "org.webrtc", "org.vosk"),
        "sdkCats": ("音视频", "直播"),
        "perms": ("CAMERA", "RECORD_AUDIO"),
        "apis": ("openCamera", "takePicture", "MediaRecorder", "AVCaptureDevice", "AVAudioRecorder", "wx.createCameraContext", "wx.scanCode", "wx.getRecorderManager", "uni.scanCode", "wxml:live-pusher", "@ohos:multimedia.camera", "@ohos:multimedia.cameraPicker", "@ohos:multimedia.audio", "@hms:core.scan.scanBarcode", "@hms:core.scan.customScan"),
        "usageKeys": ("NSCameraUsageDescription", "NSMicrophoneUsageDescription", "NSSpeechRecognitionUsageDescription"),
        "infoTypes": ["摄像头画面", "麦克风音频", "语音转写文本"],
        "rules": ["5.7.9.1"],
        "policyTerms": ("相机", "摄像头", "拍摄", "扫码", "麦克风", "录音", "语音", "视频", "直播"),
        "crossCheck": False,
    },
    {
        "id": "im_customer_service",
        "name": "即时通讯与在线客服",
        "sdkIds": ("com.tencent.imsdk", "io.rong", "com.hyphenate", "com.netease.nim", "com.qiyukf", "com.sobot", "com.meiqia"),
        "sdkCats": ("即时通讯", "客服"),
        "perms": (),
        "apis": ("open-type:contact", "wx.openCustomerServiceChat"),
        "usageKeys": (),
        "infoTypes": ["聊天/客服会话内容", "附件图片/语音"],
        "rules": ["5.1.3.3", "5.7.9.1"],
        "policyTerms": ("客服", "即时通讯", "聊天", "消息", "会话", "咨询", "客户服务"),
        "crossCheck": True,
    },
    {
        "id": "clipboard_deeplink",
        "name": "剪贴板口令读取与应用跳转/探测",
        "sdkIds": (),
        "sdkCats": (),
        "perms": ("QUERY_ALL_PACKAGES", "GET_INSTALLED_APPS", "READ_PASTEBOARD", "GET_BUNDLE_INFO"),
        "apis": ("getPrimaryClip", "setPrimaryClip", "addPrimaryClipChangedListener", "getClipboardText", "getInstalledPackages", "getInstalledApplications", "getLaunchIntentForPackage", "queryIntentActivities", "pm list packages", "isWXAppInstalled", "canOpenURL", "canOpenURL:", "LSApplicationWorkspace", "allInstalledApplications", "UIPasteboard", "generalPasteboard", "wx.getClipboardData", "wx.navigateToMiniProgram", "wx.openEmbeddedMiniProgram", "uni.getClipboardData", "@ohos.pasteboard", "@ohos:pasteboard", "@ohos.bundle.bundleManager", "@ohos:bundle.bundleManager", "canOpenLink"),
        "usageKeys": (),
        "infoTypes": ["剪贴板内容", "已安装应用列表/探测状态"],
        "rules": ["5.5.1.8", "5.7.2.1", "5.5.3.1"],
        "policyTerms": ("剪贴板", "剪切板", "口令", "应用列表", "已安装", "跳转"),
        "crossCheck": False,
    },
    {
        "id": "contacts_sms_calendar",
        "name": "通讯录、短信、通话记录与日程",
        "sdkIds": (),
        "sdkCats": (),
        "perms": ("READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "READ_CALENDAR", "WRITE_CALENDAR"),
        "apis": ("ContactsContract", "content://com.android.contacts", "SmsManager", "sendTextMessage", "content://sms", "CallLog", "CalendarContract", "PhoneStateListener", "CNContactStore", "ABAddressBook", "MFMessageComposeViewController", "CTCallCenter", "CXCallObserver", "EKEventStore", "wx.chooseContact", "wx.addPhoneContact", "wx.addPhoneCalendar", "plus.contacts"),
        "usageKeys": ("NSContactsUsageDescription", "NSCalendarsUsageDescription", "NSCalendarsFullAccessUsageDescription", "NSRemindersUsageDescription"),
        "infoTypes": ["通讯录", "短信", "通话记录", "日历日程"],
        "rules": ["5.7.6.1", "5.7.4.1", "5.7.5.1", "5.7.1.1"],
        "policyTerms": ("通讯录", "联系人", "短信", "通话记录", "日历", "日程"),
        "crossCheck": True,
    },
    {
        "id": "storage_album",
        "name": "相册与本地文件读写",
        "sdkIds": (),
        "sdkCats": (),
        "perms": ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "MANAGE_EXTERNAL_STORAGE", "READ_IMAGEVIDEO", "WRITE_IMAGEVIDEO", "READ_MEDIA", "MEDIA_LOCATION", "READ_DOCUMENT", "WRITE_DOCUMENT"),
        "apis": ("MediaStore$Images", "PHPhotoLibrary", "PHAsset", "ALAsset", "PHPickerViewController", "wx.chooseImage", "wx.chooseMedia", "wx.chooseVideo", "wx.saveImageToPhotosAlbum", "wx.saveVideoToPhotosAlbum", "wx.chooseMessageFile", "uni.chooseImage", "@ohos:file.photoAccessHelper", "@ohos:file.picker"),
        "usageKeys": ("NSPhotoLibraryUsageDescription", "NSPhotoLibraryAddUsageDescription"),
        "infoTypes": ["相册图片与视频", "本地存储文件"],
        "rules": ["5.7.11.1"],
        "policyTerms": ("相册", "照片", "图片", "存储", "文件", "媒体"),
        "crossCheck": False,
    },
    {
        "id": "cross_platform_hotfix",
        "name": "跨端容器与动态热更新",
        "sdkIds": ("com.taobao.sophix", "com.tencent.tinker", "com.meituan.robust", "io.dcloud", "io.flutter", "com.facebook.react", "org.apache.cordova", "com.getcapacitor", "com.tencent.smtt", "com.uc.webview", "org.xwalk", "com.pichillilorenzo.flutter_inappwebview", "com.just.agentweb", "com.taobao.weex", "com.taobao.windvane", "com.tencent.xweb"),
        "sdkCats": ("热更新", "WebView内核"),
        "perms": ("REQUEST_INSTALL_PACKAGES",),
        "apis": ("DexClassLoader", "InMemoryDexClassLoader", "addJavascriptInterface", "dlopen", "WKUserContentController", "addUserScript"),
        "usageKeys": (),
        "infoTypes": ["运行时代码下发", "WebView 桥交互"],
        "rules": ["5.5.2.4", "5.8.6.1", "5.5.1.3"],
        "policyTerms": ("热更新", "更新", "补丁", "WebView"),
        "crossCheck": False,
    },
    {
        "id": "ocr_identity",
        "name": "证件/银行卡/图像 OCR 识别",
        "sdkIds": ("com.intsig.ocr", "com.baidu.ocr", "com.tencent.ocr", "com.exocr.exidcard"),
        "sdkCats": (),
        "perms": (),
        "apis": ("wx.chooseLicensePlate",),
        "usageKeys": (),
        "infoTypes": ["身份证/银行卡图像", "识别出的证件文字信息"],
        "rules": ["5.2.2.1", "5.7.9.1", "5.1.3.1"],
        "policyTerms": ("ocr", "识别", "身份证", "银行卡", "证件", "名片", "扫描"),
        "crossCheck": True,
    },
]

_AD_API_TOKENS = frozenset({
    "TTAdSdk",
    "GDTAdSdk",
    "KsAdSDK",
    "ATSDK",
    "BUAdSDKManager",
    "GDTSDKConfig",
    "KSAdSDKManager",
    "wxml:ad",
    "wxml:ad-custom",
})

_SHAKE_SENSOR_TOKENS = frozenset({
    "getDefaultSensor",
    "SensorEventListener",
    "CMMotionManager",
    "startAccelerometerUpdates",
    "startGyroUpdates",
    "startDeviceMotionUpdates",
    "wx.onAccelerometerChange",
    "wx.startAccelerometer",
    "wx.onGyroscopeChange",
    "wx.startGyroscope",
    "uni.onAccelerometerChange",
    "my.onAccelerometerChange",
    "my.onGyroChange",
})


def _as_list(v: Any) -> List[Any]:
    return v if isinstance(v, list) else []


def _as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def scan_uniapp_js_zip(zf: zipfile.ZipFile, max_file_bytes: int = 4 * 1024 * 1024, max_total_bytes: int = 8 * 1024 * 1024) -> List[str]:
    """在 APK 内安全扫描 DCloud uni-app 的 app-service.js 中的敏感跨端 API 调用痕迹。"""
    hits: Set[str] = set()
    budget = max_total_bytes
    try:
        infos = [
            i for i in zf.infolist()
            if safe_name(i.filename)
            and i.filename.startswith("assets/apps/")
            and i.filename.endswith(("/www/app-service.js", "/www/app-view.js"))
        ]
    except ZIP_ERRORS:
        return []
    for info in infos:
        if budget <= 0 or info.file_size <= 0 or info.file_size > max_file_bytes:
            continue
        try:
            with zf.open(info) as fh:
                raw = fh.read(min(max_file_bytes, budget))
        except ZIP_ERRORS:
            continue
        budget -= len(raw)
        txt = raw.decode("utf-8", "ignore")
        for tok in _UNIAPP_API_TOKENS:
            if tok in txt:
                hits.add(tok)
    return sorted(hits)


def detect_packer_and_frameworks(pkg: Dict[str, Any], platform: str = "android",
                                 detected_sdks: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """识别国内主流加固壳与跨端框架容器。"""
    pkg = _as_dict(pkg)
    manifest = _as_dict(pkg.get("manifest"))
    app_name = str(manifest.get("applicationName") or pkg.get("applicationName") or "")
    so_names = [str(s).rsplit("/", 1)[-1].lower() for s in _as_list(pkg.get("nativeLibs")) if isinstance(s, str)]
    assets = [str(a).lower() for a in _as_list(pkg.get("assets")) if isinstance(a, str)]
    so_names += [a.rsplit("/", 1)[-1] for a in assets if a.endswith(".so")]
    entries = [str(e).lower() for e in _as_list(pkg.get("entries")) if isinstance(e, str)]
    pkgs = [str(p).lower() for p in _as_list(pkg.get("packages")) if isinstance(p, str)]
    fws = [str(f).lower() for f in _as_list(pkg.get("thirdPartyFrameworks")) if isinstance(f, str)]
    fws += [str(f).lower() for f in _as_list(_as_dict(pkg.get("macho")).get("linkedFrameworks")) if isinstance(f, str)]
    sdk_ids = {str(s.get("id") or "") for s in _as_list(detected_sdks) if isinstance(s, dict)}

    packers: List[str] = []
    if platform in ("android", "app", ""):
        from .judge import _so_match

        for pname, app_toks, so_toks, asset_toks, p_sdk_ids in _PACKER_SIGNS:
            hit = (
                any(tok in app_name for tok in app_toks)
                or any(
                    _so_match(sn, tok.lower()) if tok.lower().endswith(".so") else (tok.lower() in sn)
                    for tok in so_toks for sn in so_names
                )
                or any(tok.lower() in a for tok in asset_toks for a in assets)
                or any(sid in sdk_ids for sid in p_sdk_ids)
            )
            if hit and pname not in packers:
                packers.append(pname)

    frameworks: List[str] = []
    hay_all = pkgs + entries
    for fname, pkg_toks, so_toks, asset_toks, fw_toks in _FRAMEWORK_SIGNS:
        hit = (
            any(tok.lower() in h for tok in pkg_toks for h in hay_all)
            or any(tok.lower() in sn for tok in so_toks for sn in so_names)
            or any(tok.lower() in a for tok in asset_toks for a in assets)
            or any(tok.lower() == f or tok.lower() in sdk_ids for tok in fw_toks for f in fws)
            or any(tok in sdk_ids for tok in fw_toks)
        )
        if hit and fname not in frameworks:
            frameworks.append(fname)
    for mf in _as_list(pkg.get("miniappFrameworks")):
        if isinstance(mf, str) and mf and mf not in frameworks:
            frameworks.append(mf)

    cross_apis: List[str] = []
    for x in _as_list(_as_dict(pkg.get("packer")).get("crossPlatformApis")):
        if isinstance(x, str) and x not in cross_apis:
            cross_apis.append(x)
    for x in _as_list(_as_dict(pkg.get("dexGraph")).get("flutterChannels")):
        if isinstance(x, str) and x not in cross_apis:
            cross_apis.append(x)

    packed = bool(packers)
    warning = (
        f"检出国内加固壳（{'、'.join(packers)}），原始 DEX 业务代码可能被加密隐藏；"
        "静态扫描存在盲区，已抑制「权限未使用」误报，请务必配合动态抓包/Hook 复核。"
        if packed else ""
    )
    return {
        "packed": packed,
        "packers": packers,
        "frameworks": frameworks,
        "crossPlatformApis": cross_apis[:40],
        "warning": warning,
    }


def _collect_pkg_api_tokens(pkg: Dict[str, Any]) -> Set[str]:
    tokens: Set[str] = set()
    for ref in _as_list(_as_dict(pkg.get("apiRefs")).get("hits")):
        if isinstance(ref, dict) and ref.get("marker"):
            tokens.add(str(ref["marker"]))
    for ch in _as_list(_as_dict(pkg.get("dexGraph")).get("callChains")):
        if isinstance(ch, dict) and ch.get("api"):
            api_s = str(ch["api"])
            tokens.add(api_s)
            if "." in api_s:
                tokens.add(api_s.rsplit(".", 1)[-1])
                tokens.add(api_s.split(".", 1)[0])
    for sym in _as_list(_as_dict(pkg.get("macho")).get("sensitiveSymbols")):
        if isinstance(sym, dict) and sym.get("symbol"):
            tokens.add(str(sym["symbol"]))
    for sel in _as_list(_as_dict(pkg.get("macho")).get("objcSelectorsHit")):
        if isinstance(sel, str) and sel:
            tokens.add(sel)
            tokens.add(sel.split(":", 1)[0])
    for cap in _as_list(pkg.get("capabilities")):
        if isinstance(cap, dict) and cap.get("api"):
            tokens.add(str(cap["api"]))
    for wc in _as_list(pkg.get("wxmlComponents")):
        if isinstance(wc, str) and wc:
            tokens.add("wxml:" + wc)
    for x in _as_list(_as_dict(pkg.get("packer")).get("crossPlatformApis")):
        if isinstance(x, str) and x:
            tokens.add(x)
    for x in _as_list(_as_dict(pkg.get("dexGraph")).get("flutterChannels")):
        if isinstance(x, str) and x:
            tokens.add(x)
    return tokens


def extract_business_features(pkg: Dict[str, Any], platform: str = "android",
                              detected_sdks: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """把权限、系统 API、国内 SDK、跨端通道、Info.plist 与小程序接口聚合为业务功能画像。"""
    pkg = _as_dict(pkg)
    manifest = _as_dict(pkg.get("manifest"))
    perm_shorts = {
        str(p).rsplit(".", 1)[-1].upper()
        for p in _as_list(manifest.get("permissions") or pkg.get("permissions"))
        if isinstance(p, str) and p
    }
    usage_keys = {
        str(u.get("key"))
        for u in _as_list(pkg.get("usage"))
        if isinstance(u, dict) and u.get("key")
    }
    api_tokens = _collect_pkg_api_tokens(pkg)
    sdks = [s for s in _as_list(detected_sdks) if isinstance(s, dict)]

    features: List[Dict[str, Any]] = []
    for fdef in _FEATURE_DEFS:
        hit_sdks: List[str] = []
        hit_sdk_ids: Set[str] = set()
        for s in sdks:
            sid = str(s.get("id") or "")
            cat = str(s.get("category") or "")
            if sid in fdef["sdkIds"] or (fdef["sdkCats"] and cat in fdef["sdkCats"]):
                label = str(s.get("name") or sid)
                if label and label not in hit_sdks:
                    hit_sdks.append(label)
                hit_sdk_ids.add(sid)

        hit_perms = sorted(p for p in fdef["perms"] if p in perm_shorts)
        hit_apis = sorted(a for a in fdef["apis"] if a in api_tokens)
        hit_usage = sorted(k for k in fdef["usageKeys"] if k in usage_keys)

        if not (hit_sdks or hit_perms or hit_apis or hit_usage):
            continue

        if fdef["id"] == "ads_shake":
            has_ad_signal = (
                bool(hit_sdks)
                or bool(api_tokens & _AD_API_TOKENS)
                or ("NSUserTrackingUsageDescription" in hit_usage)
            )
            if not has_ad_signal:
                continue

        item: Dict[str, Any] = {
            "id": fdef["id"],
            "name": fdef["name"],
            "sdks": hit_sdks[:8],
            "apis": (hit_apis + hit_perms + hit_usage)[:10],
            "infoTypes": list(fdef["infoTypes"]),
            "rules": list(fdef["rules"]),
            "policyTerms": list(fdef["policyTerms"]),
            "crossCheck": bool(fdef["crossCheck"]),
        }
        if fdef["id"] == "ads_shake":
            has_sensor = (
                bool(api_tokens & _SHAKE_SENSOR_TOKENS)
                or ("NSMotionUsageDescription" in hit_usage)
                or bool(_as_dict(pkg.get("pierce")).get("arscShakeHints"))
            )
            item["hasShakeSignal"] = bool(has_ad_signal and has_sensor)
        parts = []
        if hit_sdks:
            parts.append("SDK：" + "、".join(hit_sdks[:3]))
        if hit_apis:
            parts.append("API：" + "、".join(hit_apis[:4]))
        if hit_perms:
            parts.append("权限：" + "、".join(hit_perms[:3]))
        if hit_usage:
            parts.append("用途：" + "、".join(hit_usage[:2]))
        if item.get("hasShakeSignal"):
            parts.append("疑似摇一摇/扭一扭广告交互")
        item["summary"] = "；".join(parts)
        features.append(item)

    return features


__all__ = [
    "scan_uniapp_js_zip",
    "detect_packer_and_frameworks",
    "extract_business_features",
]
