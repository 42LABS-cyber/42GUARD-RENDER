export function httpError(status, message) {
  const err = new Error(message);
  err.status = status;
  return err;
}

export function parseId(value) {
  const id = Number(value);
  if (!Number.isInteger(id) || id <= 0) {
    throw httpError(400, 'Invalid id');
  }
  return id;
}
