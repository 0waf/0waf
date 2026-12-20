import { Link } from 'react-router-dom';

export function NotFoundPage() {
  return (
    <div className="page">
      <div className="empty page-empty">
        <strong>页面不存在</strong>
        <p>该地址没有对应的页面，可能是链接已过期或浏览器书签已失效。</p>
        <Link className="button primary" to="/">返回总览</Link>
      </div>
    </div>
  );
}
