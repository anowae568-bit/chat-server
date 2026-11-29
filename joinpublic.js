import mongoose from 'mongoose';

export async function joinByGroupId(req, res, next, getIo) {
  try {
    const code = String(req.params.code || '').trim();
    if (!/^[a-f0-9]{24}$/i.test(code)) return next();

    const Group = mongoose.model('Group');
    const group = await Group.findById(code);
    if (!group) return res.status(404).json({ error: 'Group not found' });

    const uid = String(req.user._id);
    const already = group.members.some((m) => String(m.user) === uid);
    if (!already) {
      group.members.push({ user: req.user._id, role: 'member', joinedAt: new Date() });
      await group.save();
    }

    try {
      const io = getIo && getIo();
      if (io) io.in(`user:${uid}`).socketsJoin(`group:${String(group._id)}`);
    } catch (e) {}

    return res.json({ ok: true, groupId: String(group._id), alreadyMember: already });
  } catch (err) {
    console.error('[POST /groups/join/:id]', err);
    return res.status(500).json({ error: 'Failed to join group' });
  }
}
