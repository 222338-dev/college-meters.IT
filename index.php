<?php
// الأسرار تُقرأ من متغيرات البيئة في Render ولا تُكتب في الكود
define('SETUP_KEY', getenv('SETUP_KEY') ?: 'CHANGE-ME');
const SPECS = ['general'=>'العام (الفصل 1-2)','se'=>'هندسة البرمجيات','control'=>'التحكم الآلي','net'=>'الشبكات'];

date_default_timezone_set('Africa/Tripoli');
session_set_cookie_params(['httponly'=>true,'samesite'=>'Strict','secure'=>($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')==='https']);
session_start();
$u = parse_url(getenv('DATABASE_URL') ?: '');
if (empty($u['host'])) { http_response_code(500); exit('DATABASE_URL غير مضبوط'); }
$db = new PDO("pgsql:host={$u['host']};port=".($u['port'] ?? 5432).";dbname=".ltrim($u['path'],'/').";sslmode=require", urldecode($u['user']), urldecode($u['pass']), [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$db->exec("CREATE TABLE IF NOT EXISTS students(id SERIAL PRIMARY KEY, nid TEXT UNIQUE, name TEXT, semester INT, spec TEXT, cert BYTEA, mime TEXT, token TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, nid TEXT UNIQUE, name TEXT, pass TEXT, role TEXT, approved INT DEFAULT 0, fails INT DEFAULT 0, locked INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS attendance(student_id INT, day TEXT, mode TEXT, at TEXT, UNIQUE(student_id,day));");

function q($sql, $p=[]) { global $db; $s=$db->prepare($sql); $s->execute($p); return $s; }
function e($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function go($msg='', $page='') { $_SESSION['msg']=$msg; header('Location: ?p='.$page); exit; }

$me = isset($_SESSION['uid']) ? q('SELECT * FROM users WHERE id=? AND approved=1', [$_SESSION['uid']])->fetch() : null;
$role = $me['role'] ?? '';
$csrf = $_SESSION['csrf'] ??= bin2hex(random_bytes(16));
$hasAdmin = q("SELECT 1 FROM users WHERE role='admin'")->fetch();

function stats() {
  $out = [];
  foreach (SPECS as $k=>$label) $out[$k] = [
    'total'  => (int)q('SELECT COUNT(*) FROM students WHERE spec=?', [$k])->fetchColumn(),
    'onsite' => (int)q("SELECT COUNT(*) FROM attendance a JOIN students s ON s.id=a.student_id WHERE s.spec=? AND day=? AND mode='onsite'", [$k,date('Y-m-d')])->fetchColumn(),
    'online' => (int)q("SELECT COUNT(*) FROM attendance a JOIN students s ON s.id=a.student_id WHERE s.spec=? AND day=? AND mode='online'", [$k,date('Y-m-d')])->fetchColumn(),
  ];
  return $out;
}
if (isset($_GET['stats'])) { header('Content-Type: application/json'); echo json_encode(stats()); exit; }

if (isset($_GET['cert']) && $role==='admin') {
  $c = q('SELECT cert,mime FROM students WHERE id=?', [(int)$_GET['cert']])->fetch();
  if ($c) { header('Content-Type: '.$c['mime']); header('X-Content-Type-Options: nosniff'); echo is_resource($c['cert']) ? stream_get_contents($c['cert']) : $c['cert']; }
  exit;
}

if ($_SERVER['REQUEST_METHOD']==='POST') {
  if (!hash_equals($csrf, $_POST['csrf'] ?? '')) go('انتهت الجلسة، أعد المحاولة');
  $a = $_POST['action'] ?? '';
  $nid = trim($_POST['nid'] ?? '');
  $name = trim($_POST['name'] ?? '');
  $pass = $_POST['password'] ?? '';

  if ($a==='setup' && !$hasAdmin) {
    if (SETUP_KEY==='CHANGE-ME' || !hash_equals(SETUP_KEY, $_POST['key'] ?? '')) go('رمز الإعداد غير صحيح أو لم تغيّره في الملف','setup');
    if (strlen($pass)<8 || !$name || !$nid) go('أكمل الحقول، وكلمة المرور 8 أحرف على الأقل','setup');
    q("INSERT INTO users(nid,name,pass,role,approved) VALUES(?,?,?,'admin',1)", [$nid,$name,password_hash($pass,PASSWORD_DEFAULT)]);
    go('تم إنشاء حساب العميد، سجّل الدخول','login');
  }
  if ($a==='register') {
    $r = ($_POST['role'] ?? '')==='doctor' ? 'doctor' : 'student';
    if (!preg_match('/^\d{12}$/', $nid) || strlen($pass)<8 || !$name) go('الرقم الوطني 12 رقماً وكلمة المرور 8 أحرف على الأقل','register');
    if ($r==='student' && !q('SELECT 1 FROM students WHERE nid=?',[$nid])->fetch()) go('رقمك الوطني غير مسجل، راجع العميد','register');
    if (q('SELECT 1 FROM users WHERE nid=?',[$nid])->fetch()) go('يوجد حساب بهذا الرقم','login');
    q('INSERT INTO users(nid,name,pass,role) VALUES(?,?,?,?)', [$nid,$name,password_hash($pass,PASSWORD_DEFAULT),$r]);
    go('أُرسل طلبك، انتظر موافقة العميد');
  }
  if ($a==='login') {
    $u = q('SELECT * FROM users WHERE nid=?',[$nid])->fetch();
    if ($u && $u['locked']>time()) go('الحساب مقفل مؤقتاً، حاول بعد 15 دقيقة','login');
    if (!$u || !password_verify($pass,$u['pass'])) {
      if ($u) q('UPDATE users SET fails=(fails+1)%5, locked=CASE WHEN fails>=4 THEN ? ELSE 0 END WHERE id=?', [time()+900,$u['id']]);
      go('بيانات الدخول غير صحيحة','login');
    }
    if (!$u['approved']) go('حسابك ينتظر موافقة العميد','login');
    session_regenerate_id(true); $_SESSION['uid']=$u['id'];
    q('UPDATE users SET fails=0 WHERE id=?',[$u['id']]);
    go('مرحباً '.$u['name'],'panel');
  }
  if ($a==='logout') { session_destroy(); header('Location: ?'); exit; }

  if ($a==='add_student' && $role==='admin') {
    $f = $_FILES['cert'] ?? null;
    $img = ($f && $f['error']===0 && $f['size']<=3000000) ? getimagesize($f['tmp_name']) : false;
    if (!$img || !in_array($img['mime'],['image/jpeg','image/png'])) go('أرفق صورة الشهادة JPG أو PNG بحجم أقل من 3MB','panel');
    $sem = (int)$_POST['semester'];
    $spec = $sem<=2 ? 'general' : ($_POST['spec'] ?? '');
    if (!preg_match('/^\d{12}$/',$nid) || !$name || $sem<1 || $sem>8 || !isset(SPECS[$spec]) || ($sem>2 && $spec==='general')) go('تحقق من البيانات والتخصص','panel');
    if (q('SELECT 1 FROM students WHERE nid=?',[$nid])->fetch()) go('هذا الطالب مسجل مسبقاً','panel');
    $s = $db->prepare('INSERT INTO students(nid,name,semester,spec,cert,mime,token) VALUES(?,?,?,?,?,?,?)');
    foreach ([$nid,$name,$sem,$spec] as $i=>$v) $s->bindValue($i+1,$v);
    $s->bindValue(5, file_get_contents($f['tmp_name']), PDO::PARAM_LOB);
    $s->bindValue(6,$img['mime']); $s->bindValue(7,'GS-'.bin2hex(random_bytes(12)));
    $s->execute();
    go('تم تسجيل الطالب','panel');
  }
  if (($a==='approve' || $a==='reject') && $role==='admin') {
    q($a==='approve' ? 'UPDATE users SET approved=1 WHERE id=?' : "DELETE FROM users WHERE id=? AND role<>'admin'", [$_POST['id']]);
    go('تم تحديث الطلب','panel');
  }
  if ($a==='scan' && $me) {
    $s = q('SELECT * FROM students WHERE token=?', [$_POST['token'] ?? ''])->fetch();
    if (!$s) go('هذه البطاقة غير معروفة','panel');
    if ($role==='student' && $s['nid']!==$me['nid']) go('لا يمكنك تسجيل حضور غيرك','panel');
    $mode = $role==='student' ? 'online' : 'onsite';
    $old = q('SELECT mode FROM attendance WHERE student_id=? AND day=?',[$s['id'],date('Y-m-d')])->fetchColumn();
    if (!$old) q('INSERT INTO attendance VALUES(?,?,?,?)',[$s['id'],date('Y-m-d'),$mode,date('H:i')]);
    elseif ($old==='online' && $mode==='onsite') q("UPDATE attendance SET mode='onsite' WHERE student_id=? AND day=?",[$s['id'],date('Y-m-d')]);
    go('تم تسجيل حضور '.$s['name'],'panel');
  }
  go('العملية غير مسموحة');
}

$p = $_GET['p'] ?? '';
if (!$hasAdmin && $p!=='setup') { header('Location: ?p=setup'); exit; }
$msg = $_SESSION['msg'] ?? ''; unset($_SESSION['msg']);
$t = "<input type=hidden name=csrf value=$csrf>";
?>
<!doctype html>
<html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>حضور كلية تقنية الحاسوب - غوط الشعال</title>
<link rel="icon" href="logo.jpg">
<link href="https://fonts.googleapis.com/css2?family=Readex+Pro:wght@300;500;700&display=swap" rel="stylesheet">
<style>
:root{--blue:#063a7d;--deep:#04285a;--paper:#f3f6fb;--ink:#0d1b30;--live:#2fd39a}
*{box-sizing:border-box}body{margin:0;font-family:'Readex Pro',Tahoma,sans-serif;background:var(--paper);color:var(--ink);line-height:1.7}
header{background:var(--blue);color:#fff;padding:12px 16px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
header img{width:56px;border-radius:12px}header b{flex:1}header a{color:#fff}
main{max-width:860px;margin:auto;padding:16px}
.hero{background:var(--deep);color:#fff;border-radius:20px;padding:24px;text-align:center}
.big{font-size:4.5rem;font-weight:700;color:var(--live);font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;background:#fff}td,th{padding:10px 6px;border-bottom:1px solid #dbe3ef;text-align:center}
form,.box{background:#fff;padding:16px;border-radius:14px;margin:14px 0}
input,select,button{font:inherit;width:100%;padding:10px;margin:5px 0;border:1px solid #bccade;border-radius:8px}
button{background:var(--blue);color:#fff;border:0;cursor:pointer}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row form{margin:0;padding:0;width:90px}
.msg{background:#fff3cd;padding:10px;border-radius:8px}
#qr{display:flex;justify-content:center;background:#fff;padding:14px}
</style></head><body>
<header><img src="logo.jpg" alt="شعار الكلية"><b>كلية تقنية الحاسوب - غوط الشعال</b>
<a href="?">العداد</a>
<?php if($me): ?><a href="?p=panel">لوحتي</a><form method=post style="background:none;padding:0;margin:0"><?=$t?><button name=action value=logout>خروج</button></form>
<?php else: ?><a href="?p=login">دخول</a><a href="?p=register">إنشاء حساب</a><?php endif ?></header>
<main>
<?php if($msg) echo '<p class=msg>'.e($msg).'</p>';

if ($p==='setup' && !$hasAdmin): ?>
<form method=post><?=$t?><h2>إعداد حساب العميد</h2><input name=key type=password placeholder="رمز الإعداد"><input name=name placeholder="الاسم"><input name=nid placeholder="الرقم الوطني"><input name=password type=password placeholder="كلمة المرور"><button name=action value=setup>إنشاء الحساب</button></form>

<?php elseif($p==='login' || $p==='register'): $reg=$p==='register'; ?>
<form method=post><?=$t?><h2><?=$reg?'إنشاء حساب':'تسجيل الدخول'?></h2>
<?php if($reg): ?><input name=name placeholder="الاسم الكامل" required><select name=role><option value=student>طالب</option><option value=doctor>دكتور</option></select><?php endif ?>
<input name=nid inputmode=numeric placeholder="الرقم الوطني" required><input name=password type=password placeholder="كلمة المرور" required>
<button name=action value=<?=$p?>><?=$reg?'أرسل الطلب':'دخول'?></button></form>

<?php elseif($p==='panel' && $me):
  if($role==='student'): $s=q('SELECT * FROM students WHERE nid=?',[$me['nid']])->fetch(); ?>
  <div class=box style="text-align:center"><h2>بطاقة الطالب</h2><img src="logo.jpg" width=70><h3><?=e($s['name'])?></h3><p><?=e(SPECS[$s['spec']])?>، الفصل <?=e($s['semester'])?></p><div id=qr data-t="<?=e($s['token'])?>"></div></div>
  <?php endif ?>
  <div class=box><h2><?=$role==='student'?'تسجيل حضوري أونلاين':'مسح بطاقة طالب (حضوري)'?></h2><div id=reader></div><button id=start>افتح الكاميرا</button>
  <form method=post id=scan style="padding:0"><?=$t?><input type=hidden name=action value=scan><input type=hidden name=token></form></div>
  <?php if($role==='admin'): ?>
  <form method=post enctype=multipart/form-data><?=$t?><h2>تسجيل طالب جديد</h2><input name=name placeholder="اسم الطالب" required><input name=nid inputmode=numeric placeholder="الرقم الوطني (12 رقماً)" required>
  <input name=semester type=number min=1 max=8 placeholder="الفصل الدراسي" required><select name=spec><?php foreach(SPECS as $k=>$v) echo "<option value=$k>$v</option>"; ?></select>
  <label>صورة الشهادة الثانوية<input name=cert type=file accept="image/jpeg,image/png" required></label><button name=action value=add_student>سجّل الطالب</button></form>
  <div class=box><h2>طلبات الحسابات</h2>
  <?php $w=q('SELECT * FROM users WHERE approved=0')->fetchAll(); if(!$w) echo 'لا توجد طلبات حالياً';
  foreach($w as $u): ?><div class=row><span style="flex:1"><?=e($u['name'])?> (<?=$u['role']==='doctor'?'دكتور':'طالب'?>) <?=e($u['nid'])?></span>
  <?php foreach(['approve'=>'موافقة','reject'=>'رفض'] as $k=>$v): ?><form method=post><?=$t?><input type=hidden name=id value=<?=$u['id']?>><button name=action value=<?=$k?>><?=$v?></button></form><?php endforeach ?></div><?php endforeach ?></div>
  <div class=box><h2>الطلاب وبطاقاتهم</h2><?php foreach(q('SELECT id,name,nid,semester,token FROM students ORDER BY id DESC') as $s): ?><p><?=e($s['name'])?>، <?=e($s['nid'])?>، فصل <?=e($s['semester'])?> | <a href="?cert=<?=$s['id']?>" target=_blank>الشهادة</a></p><?php endforeach ?></div>
  <?php endif ?>

<?php else: ?>
<div class=hero><div>الحاضرون اليوم الآن</div><div class=big id=now>0</div><div>من أصل <span id=all>0</span> طالباً مسجلاً</div></div>
<table><tr><th>التخصص</th><th>المسجلون</th><th>حضوري</th><th>أونلاين</th></tr>
<?php foreach(SPECS as $k=>$v) echo "<tr id=$k><th>$v</th><td>0</td><td>0</td><td>0</td></tr>"; ?></table>
<?php endif ?>
</main>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/html5-qrcode/2.3.8/html5-qrcode.min.js"></script>
<script>
const $=id=>document.getElementById(id);
if($('qr')) new QRCode($('qr'),{text:$('qr').dataset.t,width:200,height:200});
if($('start')) $('start').onclick=()=>{
  $('start').hidden=true; let done=false; const r=new Html5Qrcode('reader');
  r.start({facingMode:'environment'},{fps:10,qrbox:220},t=>{if(done)return;done=true;$('scan').token.value=t;$('scan').submit();})
   .catch(()=>{alert('تعذر فتح الكاميرا. تأكد من إذن الكاميرا وأن الموقع يعمل عبر HTTPS');$('start').hidden=false;});
};
function count(el,to){const from=+el.textContent,t0=performance.now();
  (function f(t){const k=Math.max(0,Math.min(1,(t-t0)/600));el.textContent=Math.round(from+(to-from)*k);if(k<1)requestAnimationFrame(f)})(t0)}
async function live(){try{const d=await(await fetch('?stats=1')).json();let now=0,all=0;
  for(const k in d){const x=d[k],c=$(k).querySelectorAll('td');[x.total,x.onsite,x.online].forEach((v,i)=>count(c[i],v));now+=x.onsite+x.online;all+=x.total}
  count($('now'),now);count($('all'),all)}catch(e){}}
if($('now')){live();setInterval(live,5000)}
</script></body></html>
