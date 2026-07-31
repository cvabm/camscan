# camscan

局域网摄像头扫描：两步走。

1. **ICMP** ping `10.X.0.1` / `10.X.1.1` / `10.X.0.254` / `10.X.1.254`，找出活着的 `10.X` 网段  
2. 对每个 `10.X.0.0/16` 扫 **RTSP：554、8554**

## 用法

```bash
go build -o camscan.exe .

# 直接跑（发现网段 + 扫 RTSP）
./camscan.exe

# 结果写入文件
./camscan.exe -o cameras.txt

# 只摸网段，不扫端口
./camscan.exe -nets-only

# JSON
./camscan.exe -format json -o cameras.json
```

可选：`-timeout 20m`  `-v`

## 输出示例

```
IP              PORTS      URLS
10.110.18.39    8554       rtsp://10.110.18.39:8554/
10.200.86.46    554        rtsp://10.200.86.46:554/
```
