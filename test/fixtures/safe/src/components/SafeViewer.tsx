import React, { useEffect, useRef } from 'react';
import DOMPurify from 'dompurify';

interface SafeViewerProps {
  title: string;
  html: string;
}

export function SafeViewer({ title, html }: SafeViewerProps) {
  const boxRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (boxRef.current) {
      boxRef.current.innerHTML = '';
      boxRef.current.innerHTML = DOMPurify.sanitize(html);
    }
  }, [html]);

  return (
    <section>
      <h3>{title}</h3>
      <p>
        Docs: https://example.com/security <span dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
      </p>
      <div dangerouslySetInnerHTML={{ __html: '<p>Static trusted notice</p>' }} />
      <div ref={boxRef} />
    </section>
  );
}
