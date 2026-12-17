# FiberHomeSuper

FiberHomeSuper for HG6201T —— 通过光猫 8080 WebUI 的隐藏 USB 配置备份接口取回超级用户密码与 Telnet 密码。

## 准备
一个光猫
一个U盘，格式化成FAT32格式
电脑或者其他能连接光猫的东西

## 运行

```bash
cd /Users/steve5wutongyu6/Desktop/Project/FiberHomeSuper
python3 FiberHomeSuper.py
```

流程：选择 `1. 开始获取密码` → 输入光猫 IP（本机为 `192.168.123.62`，直接回车则用 `192.168.1.1`）→ 输入当前 useradmin 密码 → 自动提取并核验。

## 说明
- 仅用于本人自有设备。
