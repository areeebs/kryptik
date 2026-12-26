/* KRYPTIK profile menu, settings, languages, feedback and the welcome message. Preferences live only in this browser. */
(function () {
  "use strict";
  var G = window, KEY = "kryptik_prefs", CFG = G.KRYPTIK || {};
  var ACCENTS = { red: ["#ff2e3f", "Red"], blue: ["#3f8cff", "Blue"], amber: ["#f2b230", "Amber"], green: ["#34c77b", "Green"], purple: ["#b46bff", "Purple"], pink: ["#ff7ab6", "Pink"] };
  var DEF = { theme: "dark", accent: "red", size: 100, dense: false, calm: false, toasts: true, desktop: false, lang: "en" };
  var LANGS = [["en", "English"], ["zh", "中文 (简体)"], ["es", "Español"], ["hi", "हिन्दी"], ["fr", "Français"], ["ar", "العربية"], ["pt", "Português"], ["ru", "Русский"], ["de", "Deutsch"], ["ja", "日本語"], ["tr", "Türkçe"]];
  /* order of values in each row: en, zh, es, hi, fr, ar, pt, ru, de, ja, tr */
  var RAW = {
    n_overview: ["Overview", "概览", "Resumen", "अवलोकन", "Aperçu", "نظرة عامة", "Visão geral", "Обзор", "Übersicht", "概要", "Genel bakış"],
    n_feed: ["Threat feed", "威胁动态", "Flujo de amenazas", "खतरा फ़ीड", "Flux de menaces", "موجز التهديدات", "Feed de ameaças", "Лента угроз", "Bedrohungs-Feed", "脅威フィード", "Tehdit akışı"],
    n_actors: ["Threat actors", "威胁行为者", "Actores de amenazas", "खतरा समूह", "Acteurs de la menace", "جهات التهديد", "Atores de ameaça", "Группы угроз", "Bedrohungsakteure", "脅威アクター", "Tehdit aktörleri"],
    n_vulns: ["Vulnerabilities", "漏洞", "Vulnerabilidades", "कमज़ोरियाँ", "Vulnérabilités", "الثغرات", "Vulnerabilidades", "Уязвимости", "Schwachstellen", "脆弱性", "Güvenlik açıkları"],
    n_iocs: ["Indicators", "威胁指标", "Indicadores", "संकेतक", "Indicateurs", "المؤشرات", "Indicadores", "Индикаторы", "Indikatoren", "指標", "Göstergeler"],
    n_matrix: ["ATT&CK matrix", "ATT&CK 矩阵", "Matriz ATT&CK", "ATT&CK मैट्रिक्स", "Matrice ATT&CK", "مصفوفة ATT&CK", "Matriz ATT&CK", "Матрица ATT&CK", "ATT&CK-Matrix", "ATT&CK マトリクス", "ATT&CK matrisi"],
    n_risk: ["Forecast and risk", "预测与风险", "Pronóstico y riesgo", "पूर्वानुमान और जोखिम", "Prévisions et risque", "التوقعات والمخاطر", "Previsão e risco", "Прогноз и риски", "Prognose und Risiko", "予測とリスク", "Tahmin ve risk"],
    n_myfeed: ["My feed", "我的信息流", "Mi feed", "मेरा फ़ीड", "Mon flux", "صفحتي", "Meu feed", "Моя лента", "Mein Feed", "マイフィード", "Akışım"],
    n_cov: ["My coverage", "我的覆盖率", "Mi cobertura", "मेरी कवरेज", "Ma couverture", "تغطيتي", "Minha cobertura", "Моё покрытие", "Meine Abdeckung", "カバレッジ", "Kapsamım"],
    n_integ: ["Integrations", "集成", "Integraciones", "इंटीग्रेशन", "Intégrations", "التكاملات", "Integrações", "Интеграции", "Integrationen", "連携", "Entegrasyonlar"],
    nh_know: ["Know the threat", "了解威胁", "Conoce la amenaza", "खतरे को जानें", "Connaître la menace", "اعرف التهديد", "Conheça a ameaça", "Знай угрозу", "Bedrohung verstehen", "脅威を知る", "Tehdidi tanı"],
    nh_detect: ["Detections", "检测", "Detecciones", "डिटेक्शन", "Détections", "عمليات الكشف", "Detecções", "Обнаружения", "Erkennungen", "検知", "Tespitler"],
    nh_yours: ["Yours", "属于您", "Lo tuyo", "आपका", "À vous", "خاص بك", "Seu", "Ваше", "Ihres", "あなたの", "Sizin"],
    n_breaches: ["Breaches", "数据泄露", "Filtraciones", "उल्लंघन", "Fuites", "الاختراقات", "Vazamentos", "Утечки", "Datenlecks", "情報漏えい", "Sızıntılar"],
    n_rules: ["Detection rules", "检测规则", "Reglas de detección", "डिटेक्शन नियम", "Règles de détection", "قواعد الكشف", "Regras de detecção", "Правила обнаружения", "Erkennungsregeln", "検知ルール", "Tespit kuralları"],
    n_hunts: ["Hunt library", "威胁狩猎库", "Biblioteca de caza", "हंट लाइब्रेरी", "Bibliothèque de chasse", "مكتبة الصيد", "Biblioteca de caça", "Библиотека охоты", "Hunting-Bibliothek", "ハンティングライブラリ", "Avlanma kütüphanesi"],
    godark: ["Go dark", "进入暗黑模式", "Modo sigilo", "डार्क मोड में जाएँ", "Mode furtif", "الوضع الخفي", "Modo furtivo", "В тень", "Stealth-Modus", "ダークモードへ", "Gizli mod"],
    godark_sub: ["OSINT toolkit", "OSINT 工具集", "Herramientas OSINT", "OSINT टूलकिट", "Outils OSINT", "أدوات الاستخبارات المفتوحة", "Ferramentas OSINT", "Набор OSINT", "OSINT-Werkzeuge", "OSINT ツール", "OSINT araçları"],
    leave: ["Leave dark mode", "退出暗黑模式", "Salir del modo sigilo", "डार्क मोड से बाहर", "Quitter le mode furtif", "مغادرة الوضع الخفي", "Sair do modo furtivo", "Выйти из тени", "Stealth-Modus verlassen", "ダークモードを終了", "Gizli moddan çık"],
    search_ph: ["Search actors, CVEs, techniques, indicators, news ( / )", "搜索威胁行为者、CVE、技术、指标、新闻 ( / )", "Buscar actores, CVE, técnicas, indicadores, noticias ( / )", "खतरा समूह, CVE, तकनीक, संकेतक, समाचार खोजें ( / )", "Rechercher acteurs, CVE, techniques, indicateurs, actualités ( / )", "ابحث عن جهات تهديد أو ثغرات أو أساليب أو مؤشرات أو أخبار ( / )", "Buscar atores, CVEs, técnicas, indicadores, notícias ( / )", "Поиск групп, CVE, техник, индикаторов, новостей ( / )", "Akteure, CVEs, Techniken, Indikatoren, News suchen ( / )", "アクター、CVE、手法、指標、ニュースを検索 ( / )", "Aktör, CVE, teknik, gösterge, haber ara ( / )"],
    m_settings: ["Settings", "设置", "Configuración", "सेटिंग्स", "Paramètres", "الإعدادات", "Configurações", "Настройки", "Einstellungen", "設定", "Ayarlar"],
    m_language: ["Language", "语言", "Idioma", "भाषा", "Langue", "اللغة", "Idioma", "Язык", "Sprache", "言語", "Dil"],
    m_help: ["Help", "帮助", "Ayuda", "सहायता", "Aide", "مساعدة", "Ajuda", "Справка", "Hilfe", "ヘルプ", "Yardım"],
    m_feedback: ["Send feedback", "发送反馈", "Enviar comentarios", "प्रतिक्रिया भेजें", "Envoyer un commentaire", "إرسال ملاحظات", "Enviar feedback", "Отправить отзыв", "Feedback senden", "フィードバックを送信", "Geri bildirim gönder"],
    m_logout: ["Log out", "退出登录", "Cerrar sesión", "लॉग आउट", "Se déconnecter", "تسجيل الخروج", "Sair", "Выйти", "Abmelden", "ログアウト", "Çıkış yap"],
    m_signin: ["Sign in", "登录", "Iniciar sesión", "साइन इन", "Se connecter", "تسجيل الدخول", "Entrar", "Войти", "Anmelden", "ログイン", "Giriş yap"],
    m_guest: ["Browsing as a guest", "正以访客身份浏览", "Navegando como invitado", "अतिथि के रूप में ब्राउज़ कर रहे हैं", "Navigation en invité", "تتصفح كزائر", "Navegando como convidado", "Вы вошли как гость", "Als Gast unterwegs", "ゲストとして閲覧中", "Misafir olarak geziniyor"],
    m_install: ["Install as app", "安装为应用", "Instalar como app", "ऐप के रूप में इंस्टॉल करें", "Installer comme app", "تثبيت كتطبيق", "Instalar como app", "Установить как приложение", "Als App installieren", "アプリとしてインストール", "Uygulama olarak yükle"],
    m_support: ["Buy me a coffee", "请我喝杯咖啡", "Invítame a un café", "मुझे एक कॉफ़ी पिलाएँ", "Offrez-moi un café", "ادعمني بقهوة", "Me pague um café", "Угостить кофе", "Spendiere mir einen Kaffee", "コーヒーをおごる", "Bana bir kahve ısmarla"],
    s_appearance: ["Appearance", "外观", "Apariencia", "दिखावट", "Apparence", "المظهر", "Aparência", "Оформление", "Darstellung", "外観", "Görünüm"],
    s_notif: ["Notifications", "通知", "Notificaciones", "सूचनाएँ", "Notifications", "الإشعارات", "Notificações", "Уведомления", "Benachrichtigungen", "通知", "Bildirimler"],
    s_privacy: ["Privacy", "隐私", "Privacidad", "गोपनीयता", "Confidentialité", "الخصوصية", "Privacidade", "Конфиденциальность", "Datenschutz", "プライバシー", "Gizlilik"],
    r_theme: ["Theme", "主题", "Tema", "थीम", "Thème", "السمة", "Tema", "Тема", "Design", "テーマ", "Tema"],
    r_accent: ["Accent colour", "强调色", "Color de acento", "एक्सेंट रंग", "Couleur d'accent", "لون التمييز", "Cor de destaque", "Акцентный цвет", "Akzentfarbe", "アクセントカラー", "Vurgu rengi"],
    r_size: ["Text size", "文字大小", "Tamaño del texto", "टेक्स्ट आकार", "Taille du texte", "حجم النص", "Tamanho do texto", "Размер текста", "Textgröße", "文字サイズ", "Yazı boyutu"],
    r_space: ["Spacing", "间距", "Espaciado", "स्पेसिंग", "Espacement", "التباعد", "Espaçamento", "Интервалы", "Abstände", "余白", "Boşluk"],
    r_motion: ["Reduce motion", "减少动画", "Reducir movimiento", "मोशन कम करें", "Réduire les animations", "تقليل الحركة", "Reduzir movimento", "Меньше анимации", "Weniger Bewegung", "動きを減らす", "Hareketi azalt"],
    t_dark: ["Dark", "深色", "Oscuro", "डार्क", "Sombre", "داكن", "Escuro", "Тёмная", "Dunkel", "ダーク", "Koyu"],
    t_midnight: ["Midnight", "午夜", "Medianoche", "मिडनाइट", "Minuit", "منتصف الليل", "Meia-noite", "Полночь", "Mitternacht", "ミッドナイト", "Gece yarısı"],
    t_light: ["Light", "浅色", "Claro", "लाइट", "Clair", "فاتح", "Claro", "Светлая", "Hell", "ライト", "Açık"],
    t_system: ["System", "跟随系统", "Sistema", "सिस्टम", "Système", "النظام", "Sistema", "Системная", "System", "システム", "Sistem"],
    z_small: ["Small", "小", "Pequeño", "छोटा", "Petit", "صغير", "Pequeno", "Мелкий", "Klein", "小", "Küçük"],
    z_default: ["Default", "默认", "Predeterminado", "डिफ़ॉल्ट", "Par défaut", "افتراضي", "Padrão", "Обычный", "Standard", "標準", "Varsayılan"],
    z_large: ["Large", "大", "Grande", "बड़ा", "Grand", "كبير", "Grande", "Крупный", "Groß", "大", "Büyük"],
    z_larger: ["Larger", "特大", "Más grande", "और बड़ा", "Plus grand", "أكبر", "Maior", "Очень крупный", "Größer", "特大", "Daha büyük"],
    sp_comfort: ["Comfortable", "舒适", "Cómodo", "आरामदायक", "Confortable", "مريح", "Confortável", "Свободно", "Großzügig", "ゆったり", "Rahat"],
    sp_compact: ["Compact", "紧凑", "Compacto", "कॉम्पैक्ट", "Compact", "مضغوط", "Compacto", "Компактно", "Kompakt", "コンパクト", "Sıkı"],
    nt_toast: ["In-page alerts", "页面内提醒", "Avisos en la página", "पेज के अंदर अलर्ट", "Alertes dans la page", "تنبيهات داخل الصفحة", "Alertas na página", "Уведомления на странице", "Hinweise auf der Seite", "ページ内通知", "Sayfa içi uyarılar"],
    nt_desk: ["Desktop alerts", "桌面通知", "Avisos de escritorio", "डेस्कटॉप अलर्ट", "Alertes de bureau", "تنبيهات سطح المكتب", "Alertas na área de trabalho", "Системные уведомления", "Desktop-Hinweise", "デスクトップ通知", "Masaüstü uyarıları"],
    l_display: ["Display language", "显示语言", "Idioma de la interfaz", "प्रदर्शन भाषा", "Langue d'affichage", "لغة العرض", "Idioma de exibição", "Язык интерфейса", "Anzeigesprache", "表示言語", "Görüntüleme dili"],
    p_download: ["Download my data", "下载我的数据", "Descargar mis datos", "मेरा डेटा डाउनलोड करें", "Télécharger mes données", "تنزيل بياناتي", "Baixar meus dados", "Скачать мои данные", "Meine Daten herunterladen", "データをダウンロード", "Verilerimi indir"],
    p_erase: ["Erase everything on this device", "清除此设备上的所有数据", "Borrar todo en este dispositivo", "इस डिवाइस से सब कुछ मिटाएँ", "Tout effacer sur cet appareil", "مسح كل شيء على هذا الجهاز", "Apagar tudo neste dispositivo", "Удалить всё на этом устройстве", "Alles auf diesem Gerät löschen", "この端末のデータをすべて削除", "Bu cihazdaki her şeyi sil"],
    p_secure: ["Secure my Google account", "保护我的 Google 账号", "Proteger mi cuenta de Google", "मेरा Google खाता सुरक्षित करें", "Sécuriser mon compte Google", "تأمين حساب جوجل", "Proteger minha conta Google", "Защитить аккаунт Google", "Mein Google-Konto absichern", "Google アカウントを保護", "Google hesabımı güvenceye al"],
    p_2fa: ["Turn on two-step verification", "开启两步验证", "Activar la verificación en dos pasos", "दो-चरणीय सत्यापन चालू करें", "Activer la validation en deux étapes", "تفعيل التحقق بخطوتين", "Ativar a verificação em duas etapas", "Включить двухэтапную аутентификацию", "Bestätigung in zwei Schritten aktivieren", "2段階認証を有効にする", "İki adımlı doğrulamayı aç"],
    p_revoke: ["Remove KRYPTIK's access", "移除 KRYPTIK 的访问权限", "Quitar el acceso de KRYPTIK", "KRYPTIK की पहुँच हटाएँ", "Retirer l'accès de KRYPTIK", "إزالة وصول KRYPTIK", "Remover o acesso do KRYPTIK", "Отозвать доступ KRYPTIK", "Zugriff für KRYPTIK entfernen", "KRYPTIK のアクセスを削除", "KRYPTIK erişimini kaldır"],
    w_title: ["Welcome to KRYPTIK", "欢迎使用 KRYPTIK", "Te damos la bienvenida a KRYPTIK", "KRYPTIK में आपका स्वागत है", "Bienvenue sur KRYPTIK", "مرحباً بك في KRYPTIK", "Bem-vindo ao KRYPTIK", "Добро пожаловать в KRYPTIK", "Willkommen bei KRYPTIK", "KRYPTIK へようこそ", "KRYPTIK'e hoş geldiniz"],
    w_go: ["Start exploring", "开始探索", "Empezar a explorar", "एक्सप्लोर करना शुरू करें", "Commencer", "ابدأ الاستكشاف", "Começar a explorar", "Начать", "Loslegen", "見てみる", "Keşfetmeye başla"],
    w_t1: ["Press / to search anything.", "按 / 搜索任何内容。", "Pulsa / para buscar lo que quieras.", "कुछ भी खोजने के लिए / दबाएँ।", "Appuyez sur / pour tout rechercher.", "اضغط / للبحث عن أي شيء.", "Pressione / para buscar qualquer coisa.", "Нажмите /, чтобы искать что угодно.", "Drücke /, um alles zu suchen.", "/ キーで何でも検索できます。", "Her şeyi aramak için / tuşuna bas."],
    w_t2: ["Click Go dark to open the OSINT toolkit.", "点击“进入暗黑模式”打开 OSINT 工具集。", "Pulsa Modo sigilo para abrir las herramientas OSINT.", "OSINT टूलकिट खोलने के लिए डार्क मोड में जाएँ पर क्लिक करें।", "Cliquez sur Mode furtif pour ouvrir les outils OSINT.", "اضغط على الوضع الخفي لفتح أدوات OSINT.", "Clique em Modo furtivo para abrir as ferramentas OSINT.", "Нажмите «В тень», чтобы открыть набор OSINT.", "Klicke auf Stealth-Modus für die OSINT-Werkzeuge.", "「ダークモードへ」で OSINT ツールを開きます。", "OSINT araçları için Gizli mod'a tıkla."],
    w_t3: ["Build your own page in My feed.", "在“我的信息流”中搭建你自己的页面。", "Crea tu propia página en Mi feed.", "मेरा फ़ीड में अपना पेज बनाएँ।", "Créez votre propre page dans Mon flux.", "أنشئ صفحتك الخاصة في صفحتي.", "Monte sua própria página em Meu feed.", "Соберите свою страницу в «Моей ленте».", "Baue dir deine eigene Seite in Mein Feed.", "マイフィードで自分のページを作れます。", "Akışım'da kendi sayfanı oluştur."],
    w_like: ["If KRYPTIK helps you, you can support it.", "如果 KRYPTIK 对你有帮助，欢迎支持。", "Si KRYPTIK te sirve, puedes apoyarlo.", "अगर KRYPTIK आपके काम आता है, तो आप इसे सपोर्ट कर सकते हैं।", "Si KRYPTIK vous aide, vous pouvez le soutenir.", "إذا أفادك KRYPTIK يمكنك دعمه.", "Se o KRYPTIK ajuda você, pode apoiá-lo.", "Если KRYPTIK вам полезен, вы можете его поддержать.", "Wenn dir KRYPTIK hilft, kannst du es unterstützen.", "KRYPTIK が役に立ったら、応援してもらえると嬉しいです。", "KRYPTIK işine yararsa destek olabilirsin."],
    f_msg: ["Your message", "你的留言", "Tu mensaje", "आपका संदेश", "Votre message", "رسالتك", "Sua mensagem", "Ваше сообщение", "Deine Nachricht", "メッセージ", "Mesajın"],
    f_email: ["Your email, only if you want a reply (optional)", "你的邮箱，仅在需要回复时填写（可选）", "Tu correo, solo si quieres respuesta (opcional)", "आपका ईमेल, केवल जवाब चाहिए तो (वैकल्पिक)", "Votre e-mail, seulement si vous voulez une réponse (facultatif)", "بريدك الإلكتروني، فقط إذا أردت رداً (اختياري)", "Seu e-mail, só se quiser resposta (opcional)", "Ваш email, только если нужен ответ (необязательно)", "Deine E-Mail, nur für eine Antwort (optional)", "返信が必要な場合のみメールアドレス（任意）", "E-posta, yalnızca yanıt istersen (isteğe bağlı)"],
    f_send: ["Send", "发送", "Enviar", "भेजें", "Envoyer", "إرسال", "Enviar", "Отправить", "Senden", "送信", "Gönder"],
    f_thanks: ["Thank you. Your message was sent.", "谢谢。你的留言已发送。", "Gracias. Tu mensaje fue enviado.", "धन्यवाद। आपका संदेश भेज दिया गया।", "Merci. Votre message a été envoyé.", "شكراً لك. تم إرسال رسالتك.", "Obrigado. Sua mensagem foi enviada.", "Спасибо. Сообщение отправлено.", "Danke. Deine Nachricht wurde gesendet.", "ありがとうございます。送信しました。", "Teşekkürler. Mesajın gönderildi."]
  };
  var ENG = {"en": "English", "zh": "Chinese", "es": "Spanish", "hi": "Hindi", "fr": "French", "ar": "Arabic", "pt": "Portuguese", "ru": "Russian", "de": "German", "ja": "Japanese", "tr": "Turkish"};
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }
  function load() { var p = {}; try { p = JSON.parse(localStorage.getItem(KEY) || "{}") || {}; } catch (e) { } var o = {}; Object.keys(DEF).forEach(function (k) { o[k] = p[k] === undefined ? DEF[k] : p[k]; }); return o; }
  var P = load();
  function idx() { for (var i = 0; i < LANGS.length; i++) if (LANGS[i][0] === P.lang) return i; return 0; }
  function t(k) { var r = RAW[k]; return r ? (r[idx()] || r[0]) : k; }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(P)); localStorage.setItem("kryptik_calm", P.calm ? "1" : ""); } catch (e) { } }
  function sysDark() { return !G.matchMedia || G.matchMedia("(prefers-color-scheme: dark)").matches; }
  function applyLang() {
    document.documentElement.lang = P.lang;
    document.documentElement.dir = P.lang === "ar" ? "rtl" : "ltr";
    [].forEach.call(document.querySelectorAll("[data-t]"), function (el) { el.textContent = t(el.getAttribute("data-t")); });
    [].forEach.call(document.querySelectorAll("[data-tp]"), function (el) { el.setAttribute("placeholder", t(el.getAttribute("data-tp"))); });
    if (G.I18N) G.I18N.set(P.lang);
  }
  function apply() {
    var d = document.documentElement, th = P.theme === "system" ? (sysDark() ? "dark" : "light") : P.theme;
    if (G.__ops) th = "dark";
    d.setAttribute("data-theme", th);
    var a = ACCENTS[P.accent] || ACCENTS.red; d.style.setProperty("--y", a[0]); d.style.setProperty("--accent", a[0]);
    d.style.setProperty("--ui-zoom", String(P.size / 100));
    document.body && document.body.classList.toggle("dense", !!P.dense);
    document.body && document.body.classList.toggle("calm", !!P.calm);
    if (document.body) applyLang();
  }
  apply(); document.addEventListener("DOMContentLoaded", apply);
  if (G.matchMedia) { try { G.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () { if (P.theme === "system") apply(); }); } catch (e) { } }

  /* ---------- profile menu ---------- */
  var menu = null, modal = null;
  function closeMenu() { if (menu) { menu.remove(); menu = null; } }
  function initials(u) { return (u.name || "G").trim().charAt(0).toUpperCase(); }
  function avatar(u) { return u.picture && /^https:\/\//.test(u.picture) ? '<img alt="" referrerpolicy="no-referrer" src="' + esc(u.picture) + '">' : esc(initials(u)); }
  var IC = { install: '<path d="M12 3v12M7 10l5 5 5-5M5 20h14"/>', settings: '<circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1.2l2-1.5-2-3.4-2.3.9a7 7 0 0 0-2-1.2L14.2 3h-4l-.4 2.6a7 7 0 0 0-2 1.2l-2.3-.9-2 3.4 2 1.5a7 7 0 0 0 0 2.4l-2 1.5 2 3.4 2.3-.9a7 7 0 0 0 2 1.2l.4 2.6h4l.4-2.6a7 7 0 0 0 2-1.2l2.3.9 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z"/>', language: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>', help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01"/>', feedback: '<path d="M4 5h16v11H9l-5 4z"/>', support: '<path d="M4 8h13v6a4 4 0 0 1-4 4H8a4 4 0 0 1-4-4zM17 9h2a2 2 0 0 1 0 4h-2M7 3v2M11 3v2"/>', logout: '<path d="M9 4H5v16h4M16 8l4 4-4 4M20 12H9"/>' };
  function ico(k) { return '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + IC[k] + "</svg>"; }
  function mount(host, user, h) {
    var u = user || {}, google = u.provider === "google", named = google || u.provider === "local", first = (u.name || "Guest").trim().split(/\s+/)[0];
    host.innerHTML = '<button class="pbtn" id="pbtn" type="button" aria-haspopup="menu" aria-expanded="false"><span class="av">' + avatar(u) + '</span>' + (named ? '<span class="nm">' + esc(first) + "</span>" : "") + '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>';
    var btn = host.querySelector("#pbtn");
    btn.onclick = function (e) {
      e.stopPropagation(); if (menu) return closeMenu();
      menu = document.createElement("div"); menu.className = "pmenu"; menu.setAttribute("role", "menu");
      var items = [["settings", t("m_settings")], ["language", t("m_language")], ["help", t("m_help")], ["feedback", t("m_feedback")]];
      if (CFG.supportUrl) items.push(["support", t("m_support")]);
      if (G.__installPrompt) items.push(["install", t("m_install")]);
      menu.innerHTML = '<div class="pm-head">' + (u.email ? esc(u.email) : esc(u.name || "Guest")) + (u.email ? "" : (u.provider === "guest" ? '<div class="pm-sub">' + esc(t("m_guest")) + "</div>" : "")) + "</div>" +
        items.map(function (it) { return '<button role="menuitem" data-pm="' + it[0] + '" type="button">' + ico(it[0]) + esc(it[1]) + "</button>"; }).join("") + '<div class="pm-sep"></div><button role="menuitem" data-pm="logout" type="button">' + ico("logout") + esc(named || u.provider === "guest" ? t("m_logout") : t("m_signin")) + "</button>";
      host.appendChild(menu); btn.setAttribute("aria-expanded", "true");
      menu.onclick = function (ev) {
        var b = ev.target.closest("[data-pm]"); if (!b) return; var a = b.getAttribute("data-pm"); closeMenu(); btn.setAttribute("aria-expanded", "false");
        if (a === "settings") open("appearance", user, h); else if (a === "language") open("language", user, h); else if (a === "help") help();
        else if (a === "feedback") feedback(); else if (a === "install") { var ip = G.__installPrompt; if (ip) { G.__installPrompt = null; ip.prompt(); } } else if (a === "support") window.open(CFG.supportUrl, "_blank", "noopener"); else if (a === "logout") h.signOut();
      };
    };
    if (!mount.bound) { mount.bound = true; document.addEventListener("click", function (e) { if (menu && !e.target.closest(".pmenu")) { closeMenu(); var b = document.getElementById("pbtn"); if (b) b.setAttribute("aria-expanded", "false"); } }); document.addEventListener("keydown", function (e) { if (e.key === "Escape") { closeMenu(); closeModal(); } }); }
  }

  /* ---------- modals ---------- */
  function closeModal() { if (modal) { modal.remove(); modal = null; document.body.style.overflow = ""; } }
  function shell(title, bodyHtml) {
    closeModal(); modal = document.createElement("div"); modal.className = "kmodal";
    modal.innerHTML = '<div class="kscrim" data-x></div><div class="kbox" role="dialog" aria-modal="true" aria-label="' + esc(title) + '">' + bodyHtml + "</div>"; document.body.appendChild(modal); document.body.style.overflow = "hidden";
    modal.addEventListener("click", function (e) { if (e.target.closest("[data-x]")) closeModal(); }); return modal;
  }
  function narrow(title, inner) { return shell(title, '<div class="khead"><h2>' + esc(title) + '</h2><button class="kx" data-x type="button" aria-label="Close">✕</button></div><div class="kbody" style="display:block;padding:22px 26px;overflow:auto">' + inner + "</div>"); }
  function help() {
    narrow("Help", '<h3>Quick tips</h3><ul class="klist"><li>Press <b>/</b> anywhere to search actors, vulnerabilities, techniques, indicators and news.</li><li>Type an IP address, domain or port in the search box to get a full lookup.</li><li>Click a month on the forecast chart to see what CISA added then.</li><li><b>Go dark</b> in the sidebar opens the OSINT toolkit for domains, networks, email, breaches and files.</li><li>My feed lets you build your own page of widgets, with your own RSS feeds.</li></ul><h3>Install as an app</h3><ul class="klist"><li><b>Windows or Mac, Chrome or Edge:</b> click the install icon at the end of the address bar, or open the profile menu and choose Install as app. It opens in its own window with its own icon.</li><li><b>Mac, Safari:</b> File, then Add to Dock.</li><li><b>iPhone or iPad:</b> tap Share, then Add to Home Screen.</li><li><b>Android:</b> tap the browser menu, then Install app.</li></ul><h3>Good to know</h3><ul class="klist"><li>Data comes from public feeds and refreshes every few minutes for news and every hour for vulnerabilities.</li><li>A clean result never proves something is safe.</li></ul><p style="margin-top:14px"><a class="btn" target="_blank" rel="noopener noreferrer" href="https://github.com/areeebs/kryptik">Project on GitHub</a></p>');
  }
  function feedback() {
    var on = !!CFG.feedbackUrl;
    var m = narrow(t("m_feedback"), '<form id="fbf" autocomplete="off"><label class="muted" for="fb-t" style="display:block;margin-bottom:6px">Type</label><select id="fb-t" style="width:100%"><option>Idea</option><option>Something is broken</option><option>Question</option><option>Other</option></select><label class="muted" for="fb-m" style="display:block;margin:14px 0 6px">' + esc(t("f_msg")) + '</label><textarea id="fb-m" rows="6" maxlength="2000" required style="width:100%"></textarea><label class="muted" for="fb-e" style="display:block;margin:14px 0 6px">' + esc(t("f_email")) + '</label><input id="fb-e" type="email" maxlength="120" style="width:100%"><input id="fb-h" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px" aria-hidden="true"><div style="margin-top:16px;display:flex;gap:10px;align-items:center"><button class="btn pri" type="submit">' + esc(t("f_send")) + '</button><span class="muted" id="fb-s"></span></div>' + (on ? '<p class="muted" style="margin-top:12px">Your message goes straight to the person who builds KRYPTIK. Your email is never shown to anyone else, and nothing else about you is attached.</p>' : '<p class="muted" style="margin-top:12px">Sending opens a GitHub issue with your message already filled in, so you can check it and post it. GitHub issues are public, so leave out private details. You need a free GitHub account.</p>') + "</form>");
    if (!on) { var el = m.querySelector("#fb-e"); if (el) { var lb = m.querySelector('label[for="fb-e"]'); if (lb) lb.remove(); el.remove(); } }
    m.querySelector("#fbf").onsubmit = function (e) {
      e.preventDefault();
      if (!on) {
        if (m.querySelector("#fb-h").value) return;
        var ty = m.querySelector("#fb-t").value, msg = m.querySelector("#fb-m").value.slice(0, 1800), repo = (CFG.repo || "areeebs/kryptik");
        var url = "https://github.com/" + repo + "/issues/new?title=" + encodeURIComponent("[" + ty + "] " + msg.split("\n")[0].slice(0, 70)) + "&body=" + encodeURIComponent(msg + "\n\n---\nSent from the KRYPTIK feedback form. Page: " + location.hash);
        window.open(url, "_blank", "noopener"); m.querySelector("#fb-s").textContent = ""; return;
      } var s = m.querySelector("#fb-s"), btn = m.querySelector("button[type=submit]");
      if (m.querySelector("#fb-h").value) return;
      btn.disabled = true; s.textContent = "…";
      fetch(CFG.feedbackUrl, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify({ type: m.querySelector("#fb-t").value, message: m.querySelector("#fb-m").value.slice(0, 2000), email: m.querySelector("#fb-e").value.slice(0, 120), page: location.hash, _subject: "KRYPTIK feedback" }) })
        .then(function (r) { if (!r.ok) throw 0; m.querySelector(".kbody").innerHTML = '<h3>' + esc(t("f_thanks")) + "</h3>"; })
        .catch(function () { btn.disabled = false; s.textContent = "That did not send. Please try again."; });
    };
  }
  function welcome(user) {
    var u = user || {}, first = (u.name || "").trim().split(/\s+/)[0], seen; try { seen = localStorage.getItem("kryptik_welcomed"); } catch (e) { }
    if (seen) return; try { localStorage.setItem("kryptik_welcomed", "1"); } catch (e) { }
    setTimeout(function () {
      var nm = first && u.provider !== "guest" ? esc(first) : "operator";
      var m = shell(t("w_title"), '<div class="kwel"><div class="kw-bar"><i></i><i></i><i></i><span>kryptik://welcome</span></div><div class="kw-body"><div class="kwel-k"><svg viewBox="0 0 48 48" width="58" height="58" aria-hidden="true"><defs><linearGradient id="wg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff5a66"/><stop offset="1" stop-color="#a30f22"/></linearGradient></defs><path fill="url(#wg)" d="M5 3h11l-3.2 42H1.8zM19 26 38 3h9L26 31zM21 31l26 15H33.5L16 37z"/><path fill="#3f8cff" d="M40 9l7-6-2 9z"/></svg></div><div class="kw-ok">ACCESS GRANTED</div><h2>' + esc(t("w_title")) + '</h2><div class="kw-who">&gt; ' + nm + '<b class="kw-cur"></b></div><ul class="kwel-l"><li style="--d:.5s"><i>01</i>' + esc(t("w_t1")) + '</li><li style="--d:1s"><i>02</i>' + esc(t("w_t2")) + '</li><li style="--d:1.5s"><i>03</i>' + esc(t("w_t3")) + '</li></ul><div class="kact" style="justify-content:center"><button class="btn pri" data-x type="button">' + esc(t("w_go")) + "</button>" + (CFG.supportUrl ? '<a class="btn" target="_blank" rel="noopener noreferrer" href="' + esc(CFG.supportUrl) + '">☕ ' + esc(t("m_support")) + "</a>" : "") + "</div>" + (CFG.supportUrl ? '<p class="muted" style="text-align:center;margin-top:8px">' + esc(t("w_like")) + "</p>" : "") + "</div></div>");
      m.querySelector(".kbox").classList.add("kbox-s");
    }, 500);
  }

  /* ---------- settings ---------- */
  var SECTIONS = [["appearance", "s_appearance"], ["notifications", "s_notif"], ["language", "m_language"], ["privacy", "s_privacy"]];
  function seg(name, opts, val) { return '<div class="kseg" role="group">' + opts.map(function (o) { return '<button type="button" data-set="' + name + '" data-v="' + esc(o[0]) + '"' + (String(val) === String(o[0]) ? ' class="on"' : "") + ">" + esc(o[1]) + "</button>"; }).join("") + "</div>"; }
  function sw(name, on) { return '<button type="button" class="ksw' + (on ? " on" : "") + '" data-toggle="' + name + '" role="switch" aria-checked="' + (on ? "true" : "false") + '"><i></i></button>'; }
  function row(title, sub, ctl) { return '<div class="krow"><div><div class="kt">' + title + "</div>" + (sub ? '<div class="ks">' + sub + "</div>" : "") + "</div><div>" + ctl + "</div></div>"; }
  function stored() { var items = []; try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); if (k && k.indexOf("kryptik_") === 0) items.push([k, (localStorage.getItem(k) || "").length]); } } catch (e) { } return items; }
  var LABEL = { kryptik_user: "Your sign-in details", kryptik_prefs: "These settings", kryptik_feed2: "My feed boards", kryptik_feed: "Older My feed layout", kryptik_watch: "Daily watch domains and alerts", kryptik_names: "Your watchlist of names", kryptik_cov: "Imported detection rules (My coverage)", kryptik_lang: "Preferred query language", kryptik_mini: "Sidebar state", kryptik_calm: "Reduced motion flag", kryptik_welcomed: "Welcome message seen", kryptik_seen: "Alerts already shown to you", kryptik_sources: "Your own feeds and lists" };
  function pane(sec, user) {
    if (sec === "appearance") return '<h3 class="kh">' + esc(t("s_appearance")) + "</h3>" + row(esc(t("r_theme")), "Dark suits the data best. Light is still in beta, so a few charts may look rough.", seg("theme", [["dark", t("t_dark")], ["midnight", t("t_midnight")], ["light", t("t_light")], ["system", t("t_system")]], P.theme)) +
      row(esc(t("r_accent")), "Used for buttons, highlights and the active menu item.", '<div class="kdots">' + Object.keys(ACCENTS).map(function (k) { return '<button type="button" class="kdot' + (P.accent === k ? " on" : "") + '" data-set="accent" data-v="' + k + '" style="background:' + ACCENTS[k][0] + '" aria-label="' + ACCENTS[k][1] + '" title="' + ACCENTS[k][1] + '"></button>'; }).join("") + "</div>") +
      row(esc(t("r_size")), "Makes the main content larger or smaller.", seg("size", [[92, t("z_small")], [100, t("z_default")], [110, t("z_large")], [120, t("z_larger")]], P.size)) +
      row(esc(t("r_space")), "Compact fits more on screen.", seg("dense", [[false, t("sp_comfort")], [true, t("sp_compact")]], P.dense)) +
      row(esc(t("r_motion")), "Turns off animation, including the moving logo.", sw("calm", P.calm));
    if (sec === "notifications") return '<h3 class="kh">' + esc(t("s_notif")) + "</h3>" + row(esc(t("nt_toast")), "A small notice when new stories arrive while you are on the site.", sw("toasts", P.toasts)) +
      row(esc(t("nt_desk")), "A system notification when something new arrives and this tab is in the background. Your browser asks permission.", sw("desktop", P.desktop)) + '<p class="ks" style="margin-top:14px">Email alerts need a subscription. Use the sign-up on the Integrations page.</p>';
    if (sec === "language") return '<h3 class="kh">' + esc(t("l_display")) + '</h3><div class="klang">' + LANGS.map(function (l) { return '<button type="button" data-set="lang" data-v="' + l[0] + '"' + (P.lang === l[0] ? ' class="on"' : "") + '><span class="ln">' + esc(l[1]) + '</span><span class="le">' + esc(ENG[l[0]]) + '</span><svg class="lc" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12l5 5 9-10"/></svg></button>'; }).join("") + '</div><p class="ks" dir="auto" style="margin-top:16px;max-width:520px">The menus, settings, search box and welcome message are translated. News, vulnerability data and the tool pages stay in English because they come from public sources. Use your browser\'s translate feature to read those in your language. Indicators, CVE numbers and code never change.</p>';
    var it = stored();
    return '<h3 class="kh">' + esc(t("s_privacy")) + '</h3><p class="ks" style="margin-bottom:12px">KRYPTIK has no server and no account database. Everything below is stored only in this browser. Nothing is sent to us.</p>' +
      '<div class="kstore">' + (it.length ? it.map(function (x) { return '<div class="krow slim"><div class="kt">' + esc(LABEL[x[0]] || x[0]) + '</div><div class="ks">' + (x[1] > 1024 ? Math.round(x[1] / 1024) + " KB" : x[1] + " bytes") + "</div></div>"; }).join("") : '<div class="ks">Nothing is stored yet.</div>') + "</div>" +
      '<div class="kact"><button class="btn" data-act="export" type="button">' + esc(t("p_download")) + '</button><button class="btn" data-act="erase" type="button" style="border-color:#ff2e3f;color:#ff6b78">' + esc(t("p_erase")) + "</button></div>" +
      ((user && user.provider === "google") ?       '<h4 class="kh2">Google</h4><p class="ks">Two-step verification, passkeys and your password are managed by Google, not by KRYPTIK. These buttons open your Google account settings.</p><div class="kact"><a class="btn pri" target="_blank" rel="noopener noreferrer" href="https://myaccount.google.com/signinoptions/two-step-verification">' + esc(t("p_2fa")) + '</a><a class="btn" target="_blank" rel="noopener noreferrer" href="https://myaccount.google.com/security">' + esc(t("p_secure")) + '</a><a class="btn" target="_blank" rel="noopener noreferrer" href="https://myaccount.google.com/connections">' + esc(t("p_revoke")) + "</a></div>" : '<h4 class="kh2">Your account</h4><p class="ks">You are browsing without a Google account, so there is nothing to secure here. Settings and data stay in this browser. Log out and choose Continue with Google if you want account security shortcuts.</p>') +
      '<h4 class="kh2">Email</h4><p class="ks">Every email ends with an Unsubscribe link, added automatically by the sending service. Click it to stop.</p><p style="margin-top:14px"><a href="privacy.html" target="_blank" rel="noopener">Privacy policy</a> · <a href="terms.html" target="_blank" rel="noopener">Terms</a></p>';
  }
  function open(sec, user, h) {
    var cur = sec || "appearance"; if (cur === "privacy" && !(user && user.provider === "google")) cur = "appearance";
    function draw() {
      var m = shell(t("m_settings"), '<div class="khead"><h2>' + esc(t("m_settings")) + '</h2><button class="kx" data-x type="button" aria-label="Close">✕</button></div><div class="kbody"><nav class="knav" aria-label="Settings sections">' + SECTIONS.filter(function (s) { return s[0] !== "privacy" || (user && user.provider === "google"); }).map(function (s) { return '<button type="button" data-sec="' + s[0] + '"' + (s[0] === cur ? ' class="on"' : "") + ">" + esc(t(s[1])) + "</button>"; }).join("") + '</nav><div class="kpane">' + pane(cur, user) + "</div></div>");
      m.addEventListener("click", function (e) {
        var s = e.target.closest("[data-sec]"); if (s) { cur = s.getAttribute("data-sec"); return draw(); }
        var st = e.target.closest("[data-set]"); if (st) { var k = st.getAttribute("data-set"), v = st.getAttribute("data-v"); P[k] = k === "size" ? +v : (k === "dense" ? v === "true" : v); save(); apply(); return draw(); }
        var tg = e.target.closest("[data-toggle]"); if (tg) { var n = tg.getAttribute("data-toggle"); P[n] = !P[n]; if (n === "desktop" && P.desktop && G.Notification && Notification.permission !== "granted") Notification.requestPermission().then(function (r) { if (r !== "granted") { P.desktop = false; save(); draw(); } }); save(); apply(); return draw(); }
        var a = e.target.closest("[data-act]"); if (!a) return; var act = a.getAttribute("data-act");
        if (act === "export") { var o = {}; stored().forEach(function (x) { try { o[x[0]] = JSON.parse(localStorage.getItem(x[0])); } catch (er) { o[x[0]] = localStorage.getItem(x[0]); } }); var url = URL.createObjectURL(new Blob([JSON.stringify(o, null, 2)], { type: "application/json" })), l = document.createElement("a"); l.href = url; l.download = "kryptik-my-data.json"; document.body.appendChild(l); l.click(); l.remove(); setTimeout(function () { URL.revokeObjectURL(url); }, 500); }
        else if (act === "erase") { if (!confirm("Erase everything KRYPTIK saved on this device, including your sign-in, My feed boards, watched domains and these settings? This cannot be undone.")) return; stored().forEach(function (x) { try { localStorage.removeItem(x[0]); } catch (er) { } }); closeModal(); location.hash = "#/overview"; location.reload(); }
      });
    }
    draw();
  }
  function notify(title, body, always) {
    if (!P.desktop || !G.Notification || Notification.permission !== "granted" || (!always && !document.hidden)) return;
    try { new Notification(title, { body: body, tag: "kryptik-live", icon: "img/k-192.png" }); } catch (e) { }
  }
    // Turns system notifications on from a button elsewhere in the site. The browser asks for permission first.
  function enableDesktop(cb) {
    if (!G.Notification) return cb && cb(false);
    Notification.requestPermission().then(function (r) { P.desktop = r === "granted"; save(); apply(); cb && cb(P.desktop); });
  }
  G.Settings = { enableDesktop: enableDesktop, raw: RAW, mount: mount, open: open, prefs: function () { return P; }, notify: notify, help: help, apply: apply, welcome: welcome, feedback: feedback, t: t };
})();
