export default function handler(req,res){
  res.setHeader('Cache-Control','no-store');
  if(req.method!=='GET')return res.status(405).json({error:'METHOD_NOT_ALLOWED'});
  const url=process.env.SAC_SUPABASE_URL, key=process.env.SAC_SUPABASE_PUBLISHABLE_KEY;
  if(url!=='https://lhezpozllgszjbrnpqoi.supabase.co'||!/^sb_publishable_[A-Za-z0-9_-]+$/.test(key))return res.status(503).json({error:'BACKEND_NOT_CONFIGURED'});
  return res.status(200).json({url,publishableKey:key,release:'1.4.0'});
}