# camscan

局域网摄像头扫描：

1. **ICMP** ping `10.X.0.1` / `1.1` / `0.254` / `1.254`，找活着的 `10.X` 网段  
2. 对每个 `10.X.0.0/16` 扫 TCP **554、8554**  
3. **RTSP 握手**（DESCRIBE），只输出真 RTSP（不做密码尝试）

## 用法

```bash
go build -o camscan.exe .

./camscan.exe -o cameras.txt
./camscan.exe -nets-only
```

可选：`-timeout 20m`  `-v`  `-format json|csv`

## 输出

```
IP              PORTS  STATE  STATUS  URLS
10.110.18.210   554    open   200     rtsp://10.110.18.210:554/
10.110.0.33     554    auth   401     rtsp://10.110.0.33:554/
```

- `open`：200，多半可直接拉流  
- `auth`：401，需要账号密码（需自行配置）  
- `alive`：有 RTSP 应答（404/454 等），路径可能要按设备调整  
