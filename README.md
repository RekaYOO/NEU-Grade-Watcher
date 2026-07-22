# NEU Grade Watcher

单文件的东北大学成绩监控服务。支持网页二维码登录和环境变量账密自动登录；成绩首次同步或发生变化时自动发送邮件。

## 1. 修改配置

编辑 `neu_grade_watcher.py` 顶部的用户配置：

```python
PUBLIC_BASE_URL = "https://grades.example.com"
BIND_PORT = 5559
CHECK_INTERVAL_SECONDS = 15 * 60
USE_WEBVPN = True
USE_QR_LOGIN = True

SMTP_CONFIG = {
    "host": "smtp.example.com",
    "port": 465,
    "use_ssl": True,
    "username": "watcher@example.com",
    "password": None,
    "from": "watcher@example.com",
    "to": "recipient@example.com",
}
```

- `PUBLIC_BASE_URL`：邮件中登录链接使用的公网 HTTPS 地址，不要填写 `127.0.0.1`。
- `BIND_PORT`：本机监听端口；程序只监听 `127.0.0.1`。
- `CHECK_INTERVAL_SECONDS`：成绩检查间隔，最小为 `60` 秒。
- `USE_WEBVPN = True`：校外服务器通过 WebVPN 访问教务系统。
- `USE_WEBVPN = False`：具有校内 IP 的服务器直连教务系统。
- `USE_QR_LOGIN = True`：会话失效时发送网页二维码登录链接。
- `USE_QR_LOGIN = False`：使用环境变量中的学号和密码自动登录及续登。

推荐组合：

| 服务器环境 | 推荐配置 | 说明 |
|---|---|---|
| 校外 | `USE_WEBVPN = True`、`USE_QR_LOGIN = True` | WebVPN 账密登录可能触发短信或设备验证，二维码更稳定 |
| 校内 | `USE_WEBVPN = False`、`USE_QR_LOGIN = False` | 直连模式通常可以使用账密自动续登 |

当 `SMTP_CONFIG["password"] = None` 时，需要环境变量：

```bash
export NEU_WATCHER_SMTP_PASSWORD='SMTP应用专用密码'
```

账密模式还需要：

```bash
export NEU_WATCHER_USERNAME='学号'
export NEU_WATCHER_PASSWORD='统一认证密码'
```

学号和密码不会写入 `data`。程序默认只在北京时间 `09:00–21:00` 查询成绩。

启动时可临时覆盖检查间隔；不传参数时使用代码中的 `CHECK_INTERVAL_SECONDS`：

```bash
python neu_grade_watcher.py --check-interval-seconds 300
```

## 2. 安装并后台运行

以下命令适用于 Ubuntu。进入脚本所在目录(自行创建)后创建虚拟环境并安装依赖：

```bash
cd /opt/grades
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install requests pycryptodome "qrcode[pil]"
```

设置所需环境变量后，可使用 `nohup` 后台运行：

```bash
nohup .venv/bin/python neu_grade_watcher.py > watcher.out 2>&1 &
echo $! > watcher.pid
```

也可以在启动时指定检查间隔：

```bash
nohup .venv/bin/python neu_grade_watcher.py \
  --check-interval-seconds 300 > watcher.out 2>&1 &
echo $! > watcher.pid
```

本机服务地址为：

```text
http://127.0.0.1:5559
http://127.0.0.1:5559/healthz
```

其中端口应与 `BIND_PORT` 一致。查看运行状态或停止服务：

```bash
cat watcher.out
curl -s http://127.0.0.1:5559/healthz
kill "$(cat watcher.pid)"
```

每次启动都会检查已保存会话。首次成功取得成绩后会发送完整成绩快照邮件，之后仅在成绩变化时发送更新邮件。

## 3. 邮件链接与反向代理

二维码模式下，邮件中提供的链接格式为：

```text
https://grades.example.com/login/<随机登录令牌>
```

打开该链接后，`https://grades.example.com` 页面会显示东北大学统一认证二维码。链接只有在成功建立并保存教务会话后才失效。由于本脚本需要使用HTTPS访问，因此PUBLIC_BASE_URL应使用配置过SSL证书的公网地址/域名

程序只监听本机地址，例如：

```text
http://127.0.0.1:5559
```

因此 `PUBLIC_BASE_URL` 必须通过 OpenResty、Nginx 或其他 HTTPS 网关反向代理到本机服务，不能直接把 `127.0.0.1` 地址发送给用户。以 OpenResty/Nginx 为例，在域名对应的 HTTPS `server` 中加入：

```nginx
location / {
    proxy_pass http://127.0.0.1:5559;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

反向代理配置中的端口同样必须与 `BIND_PORT` 一致。无需将该端口直接开放到公网。
