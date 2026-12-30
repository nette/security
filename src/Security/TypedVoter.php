<?php declare(strict_types=1);

/**
 * This file is part of the Nette Framework (https://nette.org)
 * Copyright (c) 2004 David Grudl (https://davidgrudl.com)
 */

namespace Nette\Security;

use function is_bool;


/**
 * Voter that decides by its method decide(), only about the resources and privileges the types of the parameters
 * accept. It abstains on any other, and without the parameter $privilege on any privilege.
 *
 *   protected function decide(Principal $principal, Article $article, ArticlePrivilege $privilege): bool
 *
 * The method returns whether access is allowed, or a Vote.
 * @phpstan-require-implements Voter
 */
trait TypedVoter
{
	public function vote(Principal $principal, mixed $resource, string|\UnitEnum|null $privilege): Vote
	{
		if (!Helpers::isDecidedBy(static::class, $resource, $privilege)) {
			return Vote::Abstain;
		}

		$decision = $this->decide($principal, $resource, $privilege);
		return is_bool($decision) ? Vote::allowIf($decision) : $decision;
	}
}
