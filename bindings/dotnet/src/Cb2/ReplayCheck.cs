namespace Cb2;

/// <summary>
/// Decides on the id of a token or a proof while it is checked, on the calling thread. A check that remembers every id
/// it accepted turns the second use of a token into <see cref="ErrorCode.Replayed"/>. An id is refused when its check
/// throws, and the <see cref="Cb2Exception"/> then carries what was thrown.
/// </summary>
/// <param name="id">The token id or the proof id.</param>
/// <returns>True to accept the id, false to refuse it.</returns>
public delegate bool ReplayCheck(string id);
