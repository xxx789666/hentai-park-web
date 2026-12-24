# HentaiPark Web（修改版）

自架、單人使用的成人內容聚合網頁版，用 Docker 執行，手機與電腦的瀏覽器都能使用。

*Self-hosted, single-user web build of Hentai-Park with a reworked mobile UI. Modified from the upstream project, AGPL-3.0-only.*

> **18+** 僅限成年人在當地法律允許的範圍內使用。內容來自第三方站點，本專案不託管任何內容，也與那些站點沒有關係。

## 來源與修改聲明

本專案改自 [twobirdsfly/Hentai-Park](https://github.com/twobirdsfly/Hentai-Park) 的 [v0.17.2](https://github.com/twobirdsfly/Hentai-Park/tree/9dc14f58b59aaefba697c438058b5c7f803f95a5)，原始程式的著作權屬於原作者與各貢獻者，貢獻紀錄請見上游儲存庫。這是非官方的修改版，問題請不要回報給上游。

2026 年 12 月的主要修改：

- 只保留網頁版與它需要的 Rust 核心、站點外掛，移除 iOS、Android、Windows 用戶端。
- 重做手機版面、發現頁、作品頁與播放頁，影片頁下方列出相關作品，iPhone 可用全螢幕按鈕。
- 只打包核准清單內的站點外掛，並修改部分外掛。
- 離開本站前先顯示完整網址，確認後才開啟。
- 每天自動檢查站點能否使用。
- 人工驗證改用一般瀏覽器視窗，由使用者本人完成。
- 核心對外連線只使用 HTTPS，並加強備份與站點登入資料的加密。

## 快速開始

需要 Docker（含 Compose v2）。第一次建置要編譯 Rust 並下載瀏覽器，會花一些時間，映像檔約 2.3 GB。

1. 建立 `clients/web/.env`，把等號後面換成自己產生的長隨機字串（例如 `openssl rand -hex 32` 的輸出）：

   ```ini
   AUTH_TOKEN=請換成自己的長隨機字串
   ```

2. 在儲存庫根目錄執行：

   ```sh
   docker compose -f clients/web/compose.yaml -f clients/web/compose.build.yaml build
   docker compose -f clients/web/compose.yaml -f clients/web/compose.build.yaml up -d --pull never
   ```

3. 開啟 <http://127.0.0.1:8787>，用剛才的字串登入。

兩個 `-f` 都要帶。只用第一個檔案會下載上游的映像檔，不是這個修改版。更多設定見[部署說明](clients/web/DEPLOYMENT.md)。

## 安全提醒

- 預設只有本機連得到。需要從手機使用時，建議走 Tailscale 之類的私人網路，不要直接開放到網際網路。
- `.env`、資料卷與備份檔可能含有登入資料，不要上傳或分享。
- 自建容器會改問公共 DNS，查詢的網域會送到 `compose.build.yaml` 裡列的服務商。不需要時可以刪掉該段設定。
- 站點外掛是第三方網站的解析程式。核准清單只代表修改者看過，不是安全保證；網站改版後也可能失效。

## 目錄

| 位置 | 內容 |
|---|---|
| [clients/web](clients/web/) | 網頁畫面、伺服器、自動瀏覽器、Docker 設定 |
| [assets](assets/) | 站點外掛、翻譯、標籤資料 |
| [native](native/) | Rust 核心 |
| [clients/linux](clients/linux/)、[tools/park-bindgen](tools/park-bindgen/) | Rust 工作區需要，不要刪除 |
| [docs/ios-private/sources.csv](docs/ios-private/sources.csv) | 外掛核准清單。建置時會讀取，路徑沿用舊名；`evidence` 欄指向的審查紀錄沒有收錄 |

## 文件

[工程說明](docs/web/DEVELOPMENT.md) · [架構](docs/web/WEB_ARCHITECTURE.md) · [畫面設計](docs/design/WEB.md) · [外掛協議](docs/SOURCE_API.md) · [站點清單](docs/SITES.md)

部分文件沿用上游內容，會提到這裡沒有收錄的用戶端。

## 授權

[AGPL-3.0-only](LICENSE)，第三方聲明見 [docs/licenses](docs/licenses/README.md)。如果你修改後以網路服務的形式提供給別人使用，授權要求你同時向使用者提供修改後的原始碼。網頁的「原始碼」連結寫在 [source-code.ts](clients/web/apps/web/src/source-code.ts)，請改成你自己的儲存庫網址。
