import { navigateClick } from './app/app-context.js';

/** 发现页每一排的标题，整列可点。 */
export function DiscoverHeading({ title, note = '', href, navigate }: {
  title: string;
  note?: string;
  href: string;
  navigate: (to: string) => void;
}) {
  return (
    <h2 className="discover-heading">
      <a href={href} onClick={(event) => navigateClick(event, navigate, href)}>
        <span>{title}</span>
        {note ? <small>{note}</small> : null}
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="m9 5 7 7-7 7" />
        </svg>
      </a>
    </h2>
  );
}
