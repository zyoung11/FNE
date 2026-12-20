<div align="center">
<pre>╒═════════╗  ╒════╗   ╒════╗ ╒═════════╗
└┐  ╓───┐ ║  │    ╚╗  └┐  ╓╜ └┐  ╓───┐ ║
 │  ║   └─╜  │  ╟┐ ╚╗  │  ║   │  ║   └─╜
 │  ╚══╗     │  ║└┐ ╚╗ │  ║   │  ╚══╗   
 │  ╓──╜     │  ║ └┐ ╚╗│  ║   │  ╓──╜   
 │  ║        │  ║  └┐ ╚╡  ║   │  ║   ╒═╗
╒╛  ╚╗      ╒╛  ╚╗  └┐    ║  ╒╛  ╚═══╛ ║
└────╜      └────╜   └────╜  └─────────╜</pre>
</div>

> 本项目仅用于学习 Go 语言网络请求、AES 加解密、文件 I/O、元数据处理和并发编程

FNE 用 Go 编写，界面是浏览器网页。在线下载通过网易云接口搜索并下载歌曲。本地转换把网易云和 QQ 音乐客户端的加密音频还原成 FLAC、MP3、OGG

![在线下载界面](images/img.jpg)

| 模式 | 平台 |
|------|------|
| 在线下载 | Windows、Linux |
| 本地转换 | 仅 Windows |

预编译版本见 [Releases](https://github.com/zyoung11/FNE/releases)

## 构建

```bash
git clone https://github.com/zyoung11/FNE.git
cd FNE
go build -ldflags="-s -w" -o fne .
```

## Windows

运行 `FNE.exe` 进入终端菜单

| 菜单项 | 说明 |
|--------|------|
| 本地转换 | 默认转换和歌单转换，两种都走终端流程加网页选歌 |
| 在线下载 | 启动 Web 服务并打开浏览器，终端显示下载进度 |

配置 `defaultMode` 可跳过菜单直进指定模式

## 本地转换

需要 VIP 会员，并在官方客户端中把歌曲下载到本地。网易云的加密文件是 `.ncm`，QQ 音乐是 `.mflac` / `.mgg` 等格式。转换 QMC2 文件时 QQ 音乐客户端必须运行并处于登录状态

### 默认转换

选择加密文件夹和输出文件夹后开始转换，终端显示进度

| 输入 | 输出 | 说明 |
|------|------|------|
| `.ncm` | FLAC / MP3 | 按原始格式输出，写入元数据和封面 |
| `.mflac` | FLAC | 加密无损 FLAC |
| `.mgg` | OGG | 加密 OGG，封面暂不支持 |

已转换过的歌曲自动跳过，文件创建时间保留

### 歌单转换

在网页里选择歌单并勾选歌曲，只转换本地已有且能匹配上的歌曲。输出到以歌单命名的文件夹并保持歌单顺序，明文音频直接复制

## Web 使用

三种入口打开的是同一个网页

| 入口 | 地址 |
|------|------|
| Windows 本机 | `http://127.0.0.1:47833` |
| Linux 本机 | `http://127.0.0.1:47832` |
| Linux 服务器 | `http://<主机>:47831` |

端口固定不变。登录凭证存在浏览器 localStorage，按端口隔离，换端口要重新登录

## Linux

```bash
fne
```

不带参数直接启动下载模式，监听 `127.0.0.1:47832` 并打开浏览器

Linux 没有本地转换。下载文件交给浏览器保存，不设保存路径

## Linux 服务器部署

```bash
fne run
fne run --port 8080
sudo fne install
sudo fne uninstall
```

`run` 前台启动，监听 `0.0.0.0:47831`。`install` 写入 `/etc/systemd/system/fne.service` 并启动服务，`uninstall` 停止并移除。两者需要 root 和 systemd

下载文件由浏览器保存，服务器只在用户缓存目录暂存

## 配置文件

Windows 读程序目录下的 `./config.json`，Linux 读 `~/.config/FNE/config.json`

```json
{
  "inputFolder": "C:/CloudMusic/VipSongsDownload",
  "outputFolder": "D:/Music/Converted",
  "recursive": false,
  "nameFormat": "artist - title",
  "defaultMode": "",
  "rememberPath": true,
  "apiConcurrent": 3,
  "apiDelayMin": 200,
  "apiDelayMax": 800
}
```

| 字段 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `inputFolder` | string | - | 本地转换的输入文件夹 |
| `outputFolder` | string | - | 仅 Windows。默认保存位置，下载模式预填 |
| `recursive` | bool | false | 本地转换是否递归扫描子文件夹 |
| `nameFormat` | string | `artist - title` | 下载文件命名，可选 `title - artist` |
| `defaultMode` | string | - | 仅 Windows。启动直进的模式，`download` / `convert` / `playlist` |
| `rememberPath` | bool | true | 当前两个平台都不生效 |
| `apiConcurrent` | int | 3 | QMC2 解密的 API 并发限制 |
| `apiDelayMin` | int | 200 | QMC2 解密的 API 最小延迟，单位 ms |
| `apiDelayMax` | int | 800 | QMC2 解密的 API 最大延迟，单位 ms |

所有字段均可省略

## License

MIT