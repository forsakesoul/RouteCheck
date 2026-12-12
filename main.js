const samples=[
 ['首尔','当前路径 · 未检查','韩国节点负责中转，美国节点负责出站。地图按节点名展示，实际出口需要授权检查后才能确认。'],
 ['新加坡','未通过 · 1,800 ms','连接用了 260 毫秒。总耗时 1,800 毫秒，比设定的 1,500 毫秒多了 300 毫秒，暂时不能应用到副本。'],
 ['新加坡','已通过 · 920 ms','出口地区符合预期，总耗时低于 1,500 毫秒。你可以核对摘要，确认复查后保存到个人副本。']
]
const buttons=document.querySelectorAll('button')
function select(i){
 buttons.forEach((b,j)=>b.setAttribute('aria-pressed',String(i===j)))
 const [via,result,message]=samples[i]
 const line=document.querySelector('#line')
 line.replaceChildren()
 for(const label of ['杭州',via,'美国','Claude']){
  if(line.childNodes.length)line.append(document.createElement('span'))
  line.append(label)
 }
 line.style.color=i?'#c4afff':'#68f2cf'
 const status=document.querySelector('#status')
 status.textContent=result
 status.style.color=['#abc3d4','#ffad88','#68f2cf'][i]
 document.querySelector('#reason').textContent=message
}
buttons.forEach((b,i)=>b.onclick=()=>select(i))
select(0)

const orb = document.querySelector('.orb')
let visible = false
function syncFlow() {
  orb.classList.toggle('flowing', visible && !document.hidden && document.hasFocus())
}
new IntersectionObserver(([entry]) => {
  visible = entry.isIntersecting
  syncFlow()
}).observe(orb)
window.addEventListener('focus', syncFlow)
window.addEventListener('blur', () => orb.classList.remove('flowing'))
document.addEventListener('visibilitychange', syncFlow)
