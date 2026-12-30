import React, { createContext, useContext } from 'react';

const LessonStepContext = createContext(null);

export function LessonStepProvider({ value, children }) {
  return (
    <LessonStepContext.Provider value={value}>
      {children}
    </LessonStepContext.Provider>
  );
}

export function useLessonStepContext() {
  return useContext(LessonStepContext);
}

export default LessonStepContext;
