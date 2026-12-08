// mp-auth.js - כניסת מנהלים משותפת לדפי MANAGER-PAGE.
// הבדיקה של 4 הספרות נעשית בשרת (RPC manager_login, bcrypt + הגבלת ניסיונות).
// הדפדפן מקבל טוקן session (תוקף 12 שעות, מתחדש בכל פתיחה) ושולח אותו בכותרת x-mp-session
// בכל קריאה לטבלאות. בלי טוקן תקף - אין קריאה/כתיבה לנתונים (RLS בצד השרת).
(function(){
  const URL='https://mxgqhzjhiepjchhofclc.supabase.co/rest/v1';
  const KEY='eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im14Z3FoempoaWVwamNoaG9mY2xjIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODIwMDQwNzYsImV4cCI6MjA5NzU4MDA3Nn0._1PRPhD6H0F7Cgm4VBp1Q0dn0DLpgnPre1KSusoZWhg';
  async function rpc(name,args,token){
    const h={apikey:KEY,Authorization:'Bearer '+KEY,'Content-Type':'application/json'};
    if(token) h['x-mp-session']=token;
    const r=await fetch(URL+'/rpc/'+name,{method:'POST',headers:h,body:JSON.stringify(args||{})});
    if(!r.ok) throw new Error('rpc '+name+' '+r.status);
    const t=await r.text();
    return t?JSON.parse(t):null;
  }
  function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
  function loginError(code){
    return code==='locked'?'יותר מדי ניסיונות שגויים. נסה שוב בעוד 15 דקות':'ספרות שגויות';
  }
  window.MP={
    URL,KEY,rpc,esc,loginError,
    listManagers:()=>rpc('manager_list'),
    login:(id,pin)=>rpc('manager_login',{p_id:id,p_pin:pin}),
    session:(token)=>rpc('manager_session',{p_token:token}),
    logout:(token)=>token?rpc('manager_logout',{p_token:token}).catch(()=>{}):Promise.resolve(),
    hasRole:(mgr,role)=>!!(mgr&&Array.isArray(mgr.roles)&&mgr.roles.includes(role))
  };
})();
