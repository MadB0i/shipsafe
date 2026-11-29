import React, { useEffect, useRef } from 'react';

interface CommentCardProps {
  author: string;
  commentHtml: string;
}

export function CommentCard({ author, commentHtml }: CommentCardProps) {
  const previewRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (previewRef.current) {
      previewRef.current.innerHTML = commentHtml;
    }
  }, [commentHtml]);

  return (
    <article className="comment-card">
      <h4>{author}</h4>
      <div dangerouslySetInnerHTML={{ __html: commentHtml }} />
      <div ref={previewRef} />
    </article>
  );
}
