import React from 'react';

export default function Comment({ comment }) {
  return (
    <article className="comment">
      <h4>{comment.author}</h4>
      <div dangerouslySetInnerHTML={{ __html: comment.body }} />
    </article>
  );
}
