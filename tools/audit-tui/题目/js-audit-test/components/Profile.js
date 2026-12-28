import React from 'react';

export function Profile({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
