"""Native sealed Relay owner with independently retained work admission."""

import durable_boundary as durable
import sealed_boundary as sealed
import work_anchor as anchor


class AnchoredOwner(sealed.SealedOwner):
    """Trusted fixture host. Relay receives only the inherited ref callback."""

    _MODE = durable.Mode.SEALED

    @classmethod
    def create(cls, config, *, anchor_config,
               attempt_limit=sealed.MAX_ATTEMPTS):
        if (
            cls is not AnchoredOwner
            or type(config) is not durable.Config
            or config.mode is not durable.Mode.SEALED
            or type(anchor_config) is not anchor.AnchorConfig
            or type(config.namespace) is not str
            or type(config.generation) is not str
            or config.namespace != anchor_config.namespace
            or config.generation != anchor_config.generation
            or anchor_config.audience != anchor.AUDIENCE
            or sealed.RECIPIENT != anchor.RECIPIENT
        ):
            raise ValueError("incorrect anchored owner configuration")

        anchor.verify(anchor_config)
        local = config.directory.resolve(strict=True)
        retained = anchor_config.directory.resolve(strict=True)
        if (
            local == retained
            or local in retained.parents
            or retained in local.parents
        ):
            raise ValueError("independent fixture directories required")

        self = super().create(config, attempt_limit=attempt_limit)
        self._anchor_config = anchor_config
        return self

    def _commit(self, grant, host, actual_args):
        ref = sealed._reference(actual_args)
        if ref is None:
            return False

        with self._lock:
            if (
                self._cipher is None
                or not self._known(grant, host)
                or ref != grant.ref
            ):
                return False

            # Keep the existing CFA validation, authenticated envelope
            # verification, nonce guard and local transaction ordering.
            try:
                receipt = self._owner._admit(
                    grant._permit,
                    host,
                    {"amount": host.binding.amount},
                    _check=(grant, ref),
                )
            except BaseException:
                self._poison()
                raise

            if receipt is None:
                return False

            # Both local consumption and UNKNOWN precede all child I/O.
            decided = False
            try:
                config = self._anchor_config
                owner_config = self._owner._config
                binding = host.binding
                if (
                    type(receipt) is not durable.Receipt
                    or receipt.namespace != config.namespace
                    or owner_config.namespace != config.namespace
                    or owner_config.generation != config.generation
                    or receipt.work_id != host.work_id
                    or receipt.token_id != grant._permit.token_id
                    or receipt.call_id != binding.call_id
                    or type(receipt.amount) is not int
                    or receipt.amount != binding.amount
                    or receipt.digest != durable._digest(
                        owner_config, host, binding.amount
                    )
                    or binding.epoch != self._epoch
                ):
                    return False

                allowed = anchor.claim(
                    config,
                    work_id=receipt.work_id,
                    epoch=binding.epoch,
                    binding_digest=receipt.digest,
                    token_id=receipt.token_id,
                    call_id=receipt.call_id,
                    recipient=sealed.RECIPIENT,
                )
                if allowed is False:
                    # Authenticated duplicate. Other fresh work may proceed.
                    decided = True
                    return False
                if allowed is not True:
                    return False

                # The sole synthetic effect remains the original receiver.
                self._owner._append(receipt)
                decided = True
                return True
            except anchor.AnchorError:
                return False
            finally:
                # Includes lost replies, invalid verdicts and append faults.
                if not decided:
                    self._poison()

