import { targetTypeById } from '../data/targetTypes';

const validateInput = (type, inputText) => {
  const rec = targetTypeById(type);
  if (!rec || typeof rec.validate !== 'function') {
    return {
      valid: false,
      message: 'Invalid selection. Please choose a type.',
    };
  }
  return rec.validate(inputText);
};

export default validateInput;
