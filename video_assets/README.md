# 项目演示视频素材

本目录保存演示视频的可复现制作脚本、旁白字幕时间轴和中间素材。

- `make_video.py`：生成旁白脚本、调用 Windows SAPI、合成背景音乐、渲染 1920×1080 / 24fps 画面并编码 MP4。
- `synthesize.ps1`：用系统中文语音 `Microsoft Huihui Desktop` 逐条生成 WAV 旁白。
- `voice_script.json`：46 条旁白文本。
- `timeline.json`：场景、字幕与音轨时间轴。
- `audio.wav`：旁白 + 轻背景音乐的混音。
- `tts/`：每条旁白的 WAV 缓存。
- `previews/`：制作过程中的关键画面预览。

最终视频文件位于项目根目录：`加密流量异常检测平台_演示视频.mp4`。

重新生成：

```powershell
python video_assets/make_video.py --render
```

如果只需要更新音轨与字幕：

```powershell
python video_assets/make_video.py --audio-only --skip-tts
```
