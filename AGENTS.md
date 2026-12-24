# 網頁版工作指引

先讀 [README](README.md)。改畫面前讀[公共設計準則](docs/DESIGN.md)與[網頁版設計準則](docs/design/WEB.md)；工程與資料格式見[網頁版工程說明](docs/web/DEVELOPMENT.md)與[開發說明](docs/DEVELOPMENT.md)；外掛見[外掛協議](docs/SOURCE_API.md)、[新增站點技能](.agents/skills/add-source/SKILL.md)與[驗證技能](.agents/skills/verify-source/SKILL.md)。

## 修改邊界

- 修改前檢查工作區，保留既有改動。遷移要保全帳號、站點會話、書庫、進度、設定與下載。
- 站點規則放在 `assets/sources/`，通用網路、快取、圖片處理與隔離放在框架。保留 TLS 校驗、源隔離、跨域重定向限制與 Cookie 分區。
- 修改外掛時同步腳本版本、`assets/sources/index.json`、[核准清單](docs/ios-private/sources.csv)的版本與雜湊，並核對共享模板影響的所有外掛。雜湊吻合不代表通過安全審查。
- 診斷只記錄[診斷實作](clients/web/apps/api/src/diagnostics-log.ts)允許的欄位與文案。範例僅使用演示資料。
- 測試、抓包、截圖與驗證產物只放根目錄 `test/`，它被 Git 忽略。憑據、會話、備份與原始日誌不得進入儲存庫。
- 介面文案同步八種語言的鍵與占位符。站點內容與使用者輸入保留原文。
- 服務只綁本機並經 Tailscale 私人網路連線，不得開放到公開網路。

## 驗證

依改動選擇檢查，回報復現條件、結果與未驗證的範圍。文件改動檢查相對連結與 `git diff --check`。提交、推送與發布遵守當次任務的授權範圍。
