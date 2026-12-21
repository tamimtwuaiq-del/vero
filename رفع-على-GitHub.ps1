# شغّل هذا الملف مرة واحدة: يسجّل دخولك في GitHub ثم يرفع VERO ويطبع الرابط.
# كليك يمين على الملف > Run with PowerShell
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')

gh auth status 2>$null
if ($LASTEXITCODE -ne 0) {
  Write-Host "سيفتح المتصفح لتسجيل الدخول في GitHub..." -ForegroundColor Green
  gh auth login --web --git-protocol https --hostname github.com
}
gh auth setup-git

$login = gh api user --jq .login
git config user.name $login
git config user.email "$login@users.noreply.github.com"
git add -A
git diff --cached --quiet; if ($LASTEXITCODE -ne 0) { git commit -m "تحديث VERO" }

$exists = $false
gh repo view "$login/vero" 2>$null | Out-Null; if ($LASTEXITCODE -eq 0) { $exists = $true }
if ($exists) {
  if (-not (git remote 2>$null | Select-String -Quiet origin)) { git remote add origin "https://github.com/$login/vero.git" }
  git push -u origin main
} else {
  gh repo create vero --public --source . --remote origin --push --description "VERO — افحص موقعك قبل الإطلاق"
}

$url = "https://github.com/$login/vero"
Set-Clipboard $url
Write-Host ""
Write-Host "تم! الرابط (انسخته لك):  $url" -ForegroundColor Green
Write-Host ""
Write-Host "الخطوة الأخيرة للرابط الشغال: سيفتح Render الآن." -ForegroundColor Green
Write-Host "سجّل دخولك في Render بحساب GitHub، ثم اضغط Deploy Blueprint وانتظر 3-5 دقائق."
Write-Host "بعدها رابط المنصة يكون مثل: https://vero-xxxx.onrender.com"
Start-Process "https://render.com/deploy?repo=$url"
Read-Host "اضغط Enter للإغلاق"
